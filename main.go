package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"custos/internal/cryptoprovider"
	"custos/internal/hwmon"
	"custos/internal/limiter"
	"custos/internal/logrotate"
	"custos/internal/monitor"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// [CARD_KEK] режим ключа шифрования данных и шифр шардов (снимок из конфига).
var cfgKeyMode string
var cfgCipher string

// custos: limiter_global
var banTracker = limiter.NewFailureTracker(10, 15*time.Minute)

// custos: [TLS] глобальный клиент с поддержкой TLS
var custosHTTPClient *http.Client

func initTLS(cfg Config) {
	transport := &http.Transport{}
	// [EGRESS_LOCK]: проверка адреса ДО соединения — зеркало PEER_WHITELIST для выхода.
	transport.DialContext = egress.dialContext
	// [MTLS_PEER] кубик 52: взаимный TLS без CA — свой серт из ключа узла,
	// проверка пира pinning-ом по NodeID (членство в trusted_nodes).
	if cfg.MTLS {
		// [KEY_HIERARCHY] кубик 53: серт узла — двойной в режиме брака, иначе одиночный
		if cert, cerr := nodeTLSCert(); cerr == nil {
			transport.TLSClientConfig = &tls.Config{
				Certificates:       []tls.Certificate{cert},
				InsecureSkipVerify: true, // цепочку не проверяем: доверие — pinning по NodeID
				VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
					return verifyPeerPinned(raw, cfg.TrustedNodes)
				},
			}
		}
		if transport.TLSClientConfig == nil {
			transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
		}
		custosHTTPClient = &http.Client{Transport: transport}
		return
	}
	if cfg.TLSCA != "" {
		// Загружаем CA для проверки сервера
		caCert, err := os.ReadFile(cfg.TLSCA)
		if err == nil {
			caCertPool := x509.NewCertPool()
			caCertPool.AppendCertsFromPEM(caCert)
			transport.TLSClientConfig = &tls.Config{
				RootCAs:            caCertPool,
				InsecureSkipVerify: false, // Проверяем сертификат сервера
			}
		}
	} else {
		// Если CA нет, используем InsecureSkipVerify для тестов
		transport.TLSClientConfig = &tls.Config{
			InsecureSkipVerify: true,
		}
	}
	custosHTTPClient = &http.Client{Transport: transport}
}

// custos: monitor_start
var monitorLog, _ = os.OpenFile(custosHome()+"/monitor.jsonl", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
var nodeMonitor = monitor.New(30*time.Second, []string{nodesPath(), configPath()}, monitorLog)

func init() { nodeMonitor.Start(make(chan struct{})) }

// Храним не шкафы, а кубики: если один упадёт — легко поднять.
// Границы сети: сначала комната для своих, потом дата-центры, потом весь мир.
// [DEDUP_SHARDS]: узел хранит каждый уникальный фрагмент один раз — по хешу.

type Config struct {
	StoragePath  string   `json:"storage_path"`
	MaxStorageGB int      `json:"max_storage_gb"`
	MaxStorageMB int64    `json:"max_storage_mb"` // приоритет над ГБ, если задан
	Port         int      `json:"port"`
	NodeID       string   `json:"node_id"`       // как нас зовем в сети
	Mode         string   `json:"mode"`          // "private" | "targeted" | "public"
	TrustedNodes []string `json:"trusted_nodes"` // белый список ID узлов
	// [TLS] кубик 45
	TLSCert string `json:"tls_cert"` // путь к PEM-сертификату (если пуст — HTTP)
	TLSKey  string `json:"tls_key"`  // путь к PEM-ключу
	TLSCA   string `json:"tls_ca"`   // путь к CA-сертификату для проверки сервера клиентом
	// [HOST_GUARD] кубик: доверенные адреса источников (пусто — проверка выключена)
	AllowedHosts []string `json:"allowed_hosts"`
	// [MULTI_NODE] кубик 51: адрес прослушивания (пусто — все интерфейсы) и путь к ключу узла
	BindHost string `json:"bind_host"`
	KeyPath  string `json:"key_file"`
	// [MTLS_PEER] кубик 52: взаимный TLS без CA (pinning по NodeID)
	MTLS bool `json:"mtls"`
	// [KEY_HIERARCHY] кубик 53: режим брака двух носителей (машина + человек)
	DualID         bool   `json:"dual_id"`
	MachineKeyFile string `json:"machine_key_file"` // пусто — <home>/custos_machine.key
	HumanKeyFile   string `json:"human_key_file"`   // пусто — <home>/custos_human.key
	// [KEY_ONLY_IN_CARRIER] боевой запрет ключа на диске: софт-ключ только в явном DEV.
	// false (по умолчанию) — ключ обязан жить в носителе (карта/Рутокен). true — отладка.
	DevSoftKey bool `json:"dev_soft_key"`
	// [CARD_KEK] ключ шифрования данных (KEK): "card" — KEK в носителе (по умолчанию),
	// "none" — без шифрования шардов (старый формат). Cipher — шифр шардов.
	KeyMode string `json:"key_mode"`
	Cipher  string `json:"cipher"`
	// [INPUT_SIZE_CAP] кубик 82: потолок размера манифеста (МБ); 0 — дефолт 64 МБ.
	MaxManifestMB int64 `json:"max_manifest_mb"`
	// [CASE_POLICY] кубик 67: чувствительность имён к регистру; false — предупреждать
	// о коллизиях имён, различающихся только регистром.
	CaseSensitiveNames bool `json:"case_sensitive_names"`
	// [CSE_NODE_POLICY] кубик 34: политика размещения шифрованных шардов.
	// 0 → дефолты (3 копии, без потолка на узел, без порога места).
	PlacementCopies      int   `json:"placement_copies"`
	PlacementMaxPerNode  int   `json:"placement_max_per_node"`
	PlacementMinFreeMB   int64 `json:"placement_min_free_mb"`
	PlacementSpreadZones bool  `json:"placement_spread_zones"` // [PLACEMENT_POLICY] 30: копии — по разным зонам
	// [ENCRYPT_AT_REST] страж «на узле ноль plaintext»: при true узел
	// отказывается принимать шарды, похожие на открытый текст.
	RequireEncryptedAtRest bool `json:"require_encrypted_at_rest"`
	// [KEY_CARRIER] кубик 89: брак с носителем ключа узла (выбор фиксируется один раз).
	KeyCarrier KeyCarrierRecord `json:"key_carrier"`
	// [PEER_EXCHANGE] кубик 28: внешний адрес узла «host:port» для объявления пирам.
	// Публичный узел объявляет внешний адрес, а не loopback (иначе пиры учат 127.0.0.1).
	PublicAddr string `json:"public_addr"`
	// [OWNER_SIGN_MANIFEST] кубик 17: требовать подпись владельца на манифестах
	// (по умолчанию false — старый формат без подписи принимается).
	RequireOwnerSign bool `json:"require_owner_sign"`
	// [COPY_CHECK]: минимум живых копий на файл (0 → дефолт 3).
	MinLiveCopies int `json:"min_live_copies"`
	// [SCRUB_MODE]: час ночного скраба (0..23; -1 — выключен; дефолт 3).
	ScrubHour int `json:"scrub_hour"`
	// [MANIFEST_REPLICA]: сколько узлов держат копию манифеста (0 → дефолт 2).
	ManifestReplicas int `json:"manifest_replicas"`
	// --- [Фаза 7] эксплуатация и наблюдаемость ---
	// [EGRESS_LOCK]: исходящие соединения только к белому списку (по умолчанию false).
	EgressLock bool `json:"egress_lock"`
	// [TASK_LIMIT]: максимум одновременных задач (0 → дефолт 64).
	TaskLimit int `json:"task_limit"`
	// [LOG_ROTATE]: порог размера журнала (МБ) и срок жизни ротаций (дни).
	LogMaxMB   int `json:"log_max_mb"`
	LogMaxDays int `json:"log_max_days"`
	// Пороги ресурсных кубиков (0 → дефолты hwmon: CPU 80%, RAM 15%, 95 °C, очередь 16, 20 мс).
	CapCPUPercent  float64 `json:"cap_cpu_percent"`
	CapMemFreePct  float64 `json:"cap_mem_free_percent"`
	CapTempC       float64 `json:"cap_temp_c"`
	CapIOQueue     int     `json:"cap_io_queue"`
	CapIOLatencyMS float64 `json:"cap_io_latency_ms"`
}

type Fragment struct {
	Index int    `json:"index"`
	Path  string `json:"path"`
	Size  int64  `json:"size"`
	Hash  string `json:"hash"`
	Nonce string `json:"nonce,omitempty"` // [CARD_KEK] нонс шифра шарда (hex)
}

type Manifest struct {
	TotalHash    string     `json:"total_hash,omitempty"`
	OriginalFile string     `json:"original_file"`
	Fragments    []Fragment `json:"fragments"`
	TotalSize    int64      `json:"total_size"`
	// [CARD_KEK] envelope-шифрование: DEK обёрнут ключом KEK в носителе (карте).
	Cipher     string `json:"cipher,omitempty"`      // шифр шардов (пусто — старый формат, plaintext)
	WrappedDEK string `json:"wrapped_dek,omitempty"` // обёрнутый DEK (hex)
	DEKNonce   string `json:"dek_nonce,omitempty"`   // нонс обёртки DEK (hex)
	// [FS_TIME_TRAP] кубик 63: монотонный счётчик версий — главный признак
	// свежести; метка времени вторична (файл «из будущего» не «свежее»).
	Version     int64 `json:"version,omitempty"`
	CreatedUnix int64 `json:"created_unix,omitempty"`
	// [OWNER_SIGN_MANIFEST] кубик 17: подпись владельца над каноническим телом
	// манифеста (в браке — двойная подпись). Подмена «перепутать шарды» отсекается.
	OwnerPub      string `json:"owner_pub,omitempty"`
	OwnerSig      string `json:"owner_sig,omitempty"`
	OwnerPubHuman string `json:"owner_pub_human,omitempty"`
	OwnerSigHuman string `json:"owner_sig_human,omitempty"`
	// [CHAIN_OF_HASH]: self_hash тела манифеста и хеш предыдущей версии —
	// историю изменений нельзя незаметно переписать.
	SelfHash string `json:"self_hash,omitempty"`
	PrevHash string `json:"prev_hash,omitempty"`
}

// [MULTI_NODE] кубик 51: домашний каталог узла, заданный через --config.
var homeDir string

// [KEY_CARRIER] кубик 89: сознательная смена носителя (флаг --rebind).
var rebindRequested bool

func custosHome() string {
	if homeDir != "" {
		return homeDir
	}
	if h := os.Getenv("CUSTOS_HOME"); h != "" {
		return h
	}
	dir, _ := os.Getwd()
	return dir
}

// [MULTI_NODE] кубик 51: --config <путь> задаёт домашний каталог узла (каталог конфига).
// Возвращает os.Args без флага, чтобы диспетчер команд работал как раньше.
func parseConfigFlag(args []string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--config" || a == "-config":
			if i+1 < len(args) {
				setHomeFromConfig(args[i+1])
				i++
			}
		case strings.HasPrefix(a, "--config="):
			setHomeFromConfig(strings.TrimPrefix(a, "--config="))
		case a == "--rebind":
			rebindRequested = true // [KEY_CARRIER] кубик 89: сознательная смена носителя
		default:
			out = append(out, a)
		}
	}
	return out
}

func setHomeFromConfig(path string) {
	homeDir = filepath.Dir(expandPath(path))
}

func configPath() string {
	return filepath.Join(custosHome(), "custos_config.json")
}

func nodesPath() string {
	return filepath.Join(custosHome(), "nodes.txt")
}

func expandPath(path string) string {
	if len(path) > 0 && path[0] == '~' {
		if home, err := os.UserHomeDir(); err == nil {
			path = filepath.Join(home, path[1:])
		}
	}
	return filepath.Clean(path)
}

func showStatus(cfg Config) {
	if len(cfg.AllowedHosts) > 0 {
		fmt.Printf("[HOST_GUARD] доверенные адреса: %v\n", cfg.AllowedHosts)
	}
	fmt.Printf("Custos (узел). Хранение: %s (лимит: %d ГБ), порт: %d, режим: %s, я: %s\n", cfg.StoragePath, cfg.MaxStorageGB, cfg.Port, cfg.Mode, localNodeID())
}

func initConfig() Config {
	fmt.Println("Добро пожаловать в Custos. Настройка узла:")
	fmt.Print("Путь к папке для хранения: ")
	var p string
	_, _ = fmt.Scan(&p)
	cfg := Config{Port: 7500, MaxStorageGB: 20, Mode: "private", NodeID: "node-alpha-001"}
	if p != "" {
		cfg.StoragePath = expandPath(p)
	}
	fmt.Print("Лимит (ГБ): ")
	var s string
	_, _ = fmt.Scan(&s)
	if v, err := strconv.Atoi(s); err == nil && v > 0 {
		cfg.MaxStorageGB = v
	}
	fmt.Print("Порт: ")
	var ps string
	_, _ = fmt.Scan(&ps)
	if v, err := strconv.Atoi(ps); err == nil && v > 0 {
		cfg.Port = v
	}
	os.MkdirAll(cfg.StoragePath, 0755)
	data, _ := json.MarshalIndent(cfg, "", "  ")
	os.WriteFile(configPath(), data, 0644)
	return cfg
}

func loadConfig() Config {
	data, _ := os.ReadFile(configPath())
	var cfg Config
	json.Unmarshal(data, &cfg)
	if cfg.Mode == "" {
		cfg.Mode = "private" // по умолчанию — строго: только свои
	}
	return cfg
}

// [STARTUP_SELFTEST] строгая загрузка конфига: если файл существует, но не
// разбирается как JSON — это ошибка, а не «пустой конфиг». Раньше битый
// custos_config.json молча давал нулевой Config (порт 0 / лимит 0).
func loadConfigStrict() (Config, error) {
	data, err := os.ReadFile(configPath())
	if err != nil {
		return Config{}, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("custos_config.json не разбирается как JSON: %w", err)
	}
	if cfg.Mode == "" {
		cfg.Mode = "private"
	}
	return cfg, nil
}

func localNodeID() string {
	if id := nodeID(); id != "" { // [KEY_HIERARCHY] кубик 53: имя брака или носителя
		return id
	}
	return loadConfig().NodeID
}

// [HOST_GUARD] кубик: вынимаем адрес без порта (учитываем IPv6 в скобках).
func hostFromAddr(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

// [HOST_GUARD] кубик: контроль адреса источника.
// Пустой список — проверка выключена (обратно совместимо со старыми конфигами).
// "*" — разрешить всем; "192.168.*" — префиксная маска.
func hostAllowed(r *http.Request, cfg Config) bool {
	if len(cfg.AllowedHosts) == 0 {
		return true
	}
	host := hostFromAddr(r.RemoteAddr)
	if host == "" {
		return false
	}
	// [DNS_REBIND_GUARD] кубик 69: сверяем итоговый IP источника (а имя из
	// белого списка резолвим), а не строку имени из запроса.
	return hostMatchesAllowed(host, cfg.AllowedHosts)
}

// [HOST_GUARD] ID пира для журнала отклонений (пустая строка, если не представился).
func peerHeader(r *http.Request) string {
	return r.Header.Get("X-Custos-Peer")
}

// canAcceptPeer — сердце режима Private.
// Чужого не пускаем даже до рукопожатия.
func canAcceptPeer(peerID string, cfg Config) bool {
	switch cfg.Mode {
	case "public":
		fmt.Println("[ALERT] Public mode enabled. Ensure strong crypto and trust metrics are in place.")
		return true
	default:
		// "private" и всё неизвестное — строго по белому списку.
		// "targeted" пока ведёт себя так же; теги и дата-центры добавим отдельным кубиком.
		for _, trusted := range cfg.TrustedNodes {
			if constTimeEq(peerID, trusted) { // [TIMING_SAFE] кубик 80
				return true
			}
		}
		return false
	}
}

// withWhitelist — пропускная между комнатой и внешним миром.
func withWhitelist(next http.Handler, cfg Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// [HOST_GUARD]: контроль адреса источника (аддитивно к подписи)
		if !hostAllowed(r, cfg) {
			fmt.Printf("[ALERT] Отклонён запрос с недоверенного адреса: %q (%s)\n", peerHeader(r), r.RemoteAddr)
			banTracker.Fail(limiter.KeyFromRequest(r))
			http.Error(w, "403 Forbidden: host not allowed", http.StatusForbidden)
			return
		}
		peerID := r.Header.Get("X-Custos-Peer")
		if !canAcceptPeer(peerID, cfg) || !VerifyRequestHandshake(r, peerID) {
			fmt.Printf("[ALERT] Отклонён неизвестный узел: %q (%s)\n", peerID, r.RemoteAddr)
			banTracker.Fail(limiter.KeyFromRequest(r))
			http.Error(w, "403 Forbidden: unknown peer", http.StatusForbidden)
			return
		}
		// [TIME_GUARD] кубик 61: часы разошлись с сетью > 1 мин — приём подписей стоп.
		if timeGuardBad() && r.URL.Path != "/time" {
			fmt.Printf("[ALERT] TIME_GUARD: часы узла недостоверны, отклонён %q (%s)\n", peerID, r.RemoteAddr)
			httpErr(w, http.StatusServiceUnavailable, "clock untrusted")
			return
		}
		// [NONCE_CACHE] кубик 62: повтор уже виденной подписи внутри окна — replay.
		if nonceReplay(r, peerID) {
			fmt.Printf("[ALERT] Replay подписи от %q (%s)\n", peerID, r.RemoteAddr)
			banTracker.Fail(limiter.KeyFromRequest(r))
			httpErr(w, http.StatusForbidden, "forbidden")
			return
		}
		// [PEER_EXCHANGE] кубик 28: запоминаем подписанный адрес пира (если он его объявил).
		recordPeerFromRequest(r, peerID, cfg)
		next.ServeHTTP(w, r)
	})
}

func readNodes() ([]string, error) {
	var nodes []string
	data, err := os.ReadFile(nodesPath())
	if err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line != "" {
				nodes = append(nodes, line)
			}
		}
	}
	// [PEER_EXCHANGE] кубик 28: подмешиваем выученные адреса узлов из белого списка,
	// чтобы новые адреса работали без ручной правки nodes.txt.
	for _, u := range knownPeerURLs() {
		if !peerHasURL(nodes, u) {
			nodes = append(nodes, u)
		}
	}
	if len(nodes) == 0 {
		return nil, fmt.Errorf("не найден список узлов: %v", err)
	}
	return nodes, nil
}

func writeNodes(nodes []string) error {
	// [ATOMIC_WRITE] кубик 77: список узлов не бывает наполовину записан.
	return atomicWriteFile(nodesPath(), []byte(strings.Join(nodes, "\n")), 0644)
}

func stagingDir(name string) string {
	return filepath.Join("fragments", name)
}

func splitFile(filePath string) {
	f, err := os.Open(filePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка открытия: %v\n", err)
		os.Exit(1)
	}
	defer f.Close()

	// [FILE_DEDUP]: если такой файл уже разрезан — не режем второй раз.
	if preHash, _, herr := fileTotalHash(filePath); herr == nil {
		if existingName, ok := findManifestByTotalHash(preHash); ok {
			fmt.Printf("[DEDUP] Файл уже в системе: «%s» (total_hash %s...) — разрезка не нужна\n", existingName, preHash[:16])
			os.Exit(0)
		}
	}
	stat, _ := f.Stat()
	chunk := 4 * 1024 * 1024
	dir := stagingDir(filepath.Base(filePath))
	os.MkdirAll(dir, 0755)

	// [CARD_KEK] вариант A: KEK живёт в носителе (карте). На файл рождаем DEK,
	// оборачиваем его носителем, шарды шифруем DEK. total_hash — по открытому тексту.
	encrypt := keyMode() != "none"
	var prov cryptoprovider.Provider
	var dek []byte
	if encrypt {
		var perr error
		prov, perr = shardCipher(cipherName())
		if perr != nil {
			fmt.Fprintf(os.Stderr, "[CARD_KEK] шифр недоступен: %v\n", perr)
			os.Exit(1)
		}
		if dataKeyCarrier() == nil {
			fmt.Fprintln(os.Stderr, "[CARD_KEK] носитель KEK не подключён — шифрование пропущено (plaintext)")
			encrypt = false
		} else {
			dek, perr = newDEK()
			if perr != nil {
				fmt.Fprintf(os.Stderr, "[CARD_KEK] DEK: %v\n", perr)
				os.Exit(1)
			}
		}
	}

	var manifest Manifest
	manifest.OriginalFile = filePath
	manifest.TotalSize = stat.Size()
	manifest.Version = 1 // [FS_TIME_TRAP] кубик 63: монотонный счётчик версий
	manifest.CreatedUnix = stat.ModTime().Unix()
	totalHash := sha256.New()
	if encrypt {
		wrappedDEK, dekNonce, werr := wrapDEKForManifest(dek)
		if werr != nil {
			fmt.Fprintf(os.Stderr, "[CARD_KEK] обёртка DEK: %v\n", werr)
			os.Exit(1)
		}
		manifest.Cipher = prov.Name()
		manifest.WrappedDEK = wrappedDEK
		manifest.DEKNonce = dekNonce
		fmt.Printf("[CARD_KEK] DEK обёрнут носителем (KEK не покидает носитель); шифр шардов: %s\n", prov.Name())
	}

	// [SWAP_DUMP] кубик 74, страта 2: буфер ключа (DEK) пришпиливаем в RAM —
	// он не должен утечь в своп/образ сна. Страта 3 (ключ в чипе) уже дана
	// CARD_KEK/KEY_CARRIER: наружу уходит только обёрнутый DEK.
	if encrypt && len(dek) > 0 {
		if lerr := lockSecret(dek); lerr == nil {
			defer unlockSecret(dek)
		}
	}

	buffer := make([]byte, chunk)
	idx := 0
	for {
		n, rerr := f.Read(buffer)
		if n == 0 {
			break
		}
		if rerr != nil && rerr != io.EOF {
			fmt.Fprintf(os.Stderr, "Ошибка чтения: %v\n", rerr)
			os.Exit(1)
		}
		plain := buffer[:n]
		totalHash.Write(plain) // total_hash — по открытому тексту

		out := plain
		nonceHex := ""
		if encrypt {
			nonce, nerr := cryptoprovider.NewNonce(prov)
			if nerr != nil {
				fmt.Fprintf(os.Stderr, "[CARD_KEK] нонс: %v\n", nerr)
				os.Exit(1)
			}
			ct, cerr := prov.Encrypt(dek, nonce, plain, nil)
			if cerr != nil {
				fmt.Fprintf(os.Stderr, "[CARD_KEK] шифр шарда: %v\n", cerr)
				os.Exit(1)
			}
			out = ct
			nonceHex = fmt.Sprintf("%x", nonce)
		}

		fragPath := filepath.Join(dir, fmt.Sprintf("part_%04d.bin", idx))
		// [ATOMIC_WRITE] кубик 77: temp + fsync + rename — обрыв не оставит
		// наполовину записанный фрагмент, который Phoenix принял бы за готовый.
		if werr := atomicWriteFile(fragPath, out, 0644); werr != nil {
			fmt.Fprintf(os.Stderr, "Ошибка записи фрагмента: %v\n", werr)
			os.Exit(1)
		}

		h := sha256.Sum256(out)
		manifest.Fragments = append(manifest.Fragments, Fragment{
			Index: idx, Path: fragPath, Size: int64(len(out)), Hash: fmt.Sprintf("%x", h[:]), Nonce: nonceHex,
		})
		idx++
	}

	manifest.TotalHash = fmt.Sprintf("%x", totalHash.Sum(nil))
	// [CHAIN_OF_HASH]/[VERSION_FORK]: если файл уже разрезался, новая разрезка —
	// это НОВАЯ версия, сцепленная с головой журнала (PrevHash = head).
	if led := loadVersionLedger(dir); len(led.Versions) > 0 {
		manifest.Version = led.Versions[len(led.Versions)-1].Version + 1
		manifest.PrevHash = led.Head
	}
	// [OWNER_SIGN_MANIFEST] кубик 17: подпись владельца над телом манифеста.
	if serr := signManifest(&manifest); serr != nil {
		fmt.Fprintf(os.Stderr, "[OWNER_SIGN_MANIFEST] манифест не подписан: %v\n", serr)
		manifest.SelfHash = manifestSelfHash(manifest)
	}
	// [VERSIONS_LOCK]/[CHAIN_OF_HASH]: фиксируем версию в журнале.
	if cerr := applyManifestChain(dir, &manifest); cerr != nil {
		fmt.Fprintf(os.Stderr, "[CHAIN_OF_HASH] %v\n", cerr)
	}
	mPath := filepath.Join(dir, "manifest.json")
	mData, _ := json.MarshalIndent(manifest, "", "  ")
	// [ATOMIC_WRITE] кубик 77
	if werr := atomicWriteFile(mPath, mData, 0644); werr != nil {
		fmt.Fprintf(os.Stderr, "Ошибка записи манифеста: %v\n", werr)
		os.Exit(1)
	}
	fmt.Printf("Готово: %d фрагментов. Манифест: %s\n", len(manifest.Fragments), mPath)
}

// [FILE_DEDUP] кубик: дедуп уровня файла.
// Поточный SHA256 целого файла — большой файл не читается в память целиком.
func fileTotalHash(filePath string) (string, int64, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), n, nil
}

// [FILE_DEDUP] ищем среди локальных разрезок манифест с тем же total_hash.
// Возвращаем имя (папку в fragments/), под которым файл уже лежит.
func findManifestByTotalHash(totalHash string) (string, bool) {
	if totalHash == "" {
		return "", false
	}
	paths, _ := filepath.Glob(filepath.Join("fragments", "*", "manifest.json"))
	for _, mPath := range paths {
		mData, err := os.ReadFile(mPath)
		if err != nil {
			continue
		}
		var m Manifest
		if json.Unmarshal(mData, &m) != nil {
			continue
		}
		if m.TotalHash == totalHash {
			return filepath.Base(filepath.Dir(mPath)), true
		}
	}
	return "", false
}

// [FILE_DEDUP] спрашиваем узел: хранит ли он уже файл с таким total_hash.
func nodeHasFile(nodeURL, name, totalHash string) bool {
	req, err := http.NewRequest(http.MethodGet, nodeURL+"/manifest/"+name, nil)
	if err != nil {
		return false
	}
	req.Header.Set("X-Custos-Peer", localNodeID())
	SetHandshake(req)
	resp, err := custosHTTPClient.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return false
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return false
	}
	var m Manifest
	if json.Unmarshal(body, &m) != nil {
		return false
	}
	return m.TotalHash != "" && m.TotalHash == totalHash
}

func restoreFile(manifestPath, outPath string) {
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка чтения манифеста: %v\n", err)
		os.Exit(1)
	}
	var manifest Manifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка разбора манифеста: %v\n", err)
		os.Exit(1)
	}

	out, err := os.Create(outPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка создания файла: %v\n", err)
		os.Exit(1)
	}
	defer out.Close()

	// [CARD_KEK] разворачиваем DEK носителем (картой), если манифест зашифрован.
	var dek []byte
	var prov cryptoprovider.Provider
	if manifest.Cipher != "" {
		var derr error
		dek, derr = unwrapDEKFromManifest(manifest.WrappedDEK, manifest.DEKNonce)
		if derr != nil {
			fmt.Fprintf(os.Stderr, "[CARD_KEK] DEK не развёрнут (нужна карта и PIN): %v\n", derr)
			os.Exit(1)
		}
		prov, derr = shardCipher(manifest.Cipher)
		if derr != nil {
			fmt.Fprintf(os.Stderr, "[CARD_KEK] шифр недоступен: %v\n", derr)
			os.Exit(1)
		}
	}

	buffer := make([]byte, 4*1024*1024)
	for _, frag := range manifest.Fragments {
		ff, err := os.Open(frag.Path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Фрагмент недоступен: %s (%v)\n", frag.Path, err)
			os.Exit(1)
		}
		n, _ := io.ReadFull(ff, buffer[:frag.Size])
		ff.Close()

		h := sha256.Sum256(buffer[:n])
		got := fmt.Sprintf("%x", h[:])
		if got != frag.Hash {
			fmt.Fprintf(os.Stderr, "Хеш фрагмента %d не совпал! Файл повреждён или подменён.\n", frag.Index)
			os.Exit(1)
		}
		plain := buffer[:n]
		if manifest.Cipher != "" {
			nonce, nerr := hex.DecodeString(frag.Nonce)
			if nerr != nil {
				fmt.Fprintf(os.Stderr, "[CARD_KEK] нонс фрагмента %d не разобран: %v\n", frag.Index, nerr)
				os.Exit(1)
			}
			pt, derr := prov.Decrypt(dek, nonce, buffer[:n], nil)
			if derr != nil {
				fmt.Fprintf(os.Stderr, "[CARD_KEK] расшифровка фрагмента %d не удалась: %v\n", frag.Index, derr)
				os.Exit(1)
			}
			plain = pt
		}
		out.Write(plain)
		fmt.Printf("Фрагмент %d OK (%d байт)\n", frag.Index, n)
	}
	fmt.Printf("Сборка завершена: %s\n", outPath)
}

// [PIECE_HASH]/[PIECE_VERIFY_ON_WRITE]/[NONCE_FRAG] кубики: отправка куска с
// заявленным хешем и одноразовым нонсом. Узел сверит хеш ДО записи и отвергнет
// повтор того же куска с тем же нонсом (REPLAY_GUARD).
func putFragment(nodeURL, name string, index int, data []byte, expectedHash string) ([]byte, error) {
	url := fmt.Sprintf("%s/fragment/%s/%d", nodeURL, name, index)
	if err := ssrfBlockedURL(url); err != nil { // [SSRF_GUARD] кубик 84
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPut, url, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Custos-Peer", localNodeID())
	SetHandshake(req)
	if expectedHash != "" {
		req.Header.Set(headerPieceHash, expectedHash) // [PIECE_VERIFY_ON_WRITE]
	}
	req.Header.Set(headerPieceNonce, randomHex(16)) // [NONCE_FRAG]
	res, err := custosHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != 201 && res.StatusCode != 200 {
		return nil, fmt.Errorf("код %d: %s", res.StatusCode, string(body))
	}
	return body, nil
}

func putFile(url string, data []byte) ([]byte, error) {
	if err := ssrfBlockedURL(url); err != nil { // [SSRF_GUARD] кубик 84
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPut, url, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Custos-Peer", localNodeID()) // представляемся белому списку
	SetHandshake(req)
	// [TLS] используем глобальный клиент
	res, err := custosHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != 201 && res.StatusCode != 200 {
		return nil, fmt.Errorf("код %d: %s", res.StatusCode, string(body))
	}
	return body, nil
}

func pushFile(filePath string, nodes []string) {
	if len(nodes) == 0 {
		var err error
		nodes, err = readNodes()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Ошибка: %v\n", err)
			os.Exit(1)
		}
	}

	name := filepath.Base(filePath)
	var failed []string // [PUSH-TOLERANT] мёртвый узел не убивает push
	var skipped int     // [FILE_DEDUP] узлы, где файл уже есть
	manifestPath := filepath.Join(stagingDir(name), "manifest.json")
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Сначала разрежь файл: ./custos %s\n", filePath)
		os.Exit(1)
	}
	var manifest Manifest
	json.Unmarshal(data, &manifest)

	for _, nodeURL := range nodes {
		nodeOK := true
		fmt.Printf("=== Отправка на %s ===\n", nodeURL)
		// [FILE_DEDUP]: если узел уже хранит этот файл — не гоняем шарды повторно
		if manifest.TotalHash != "" && nodeHasFile(nodeURL, name, manifest.TotalHash) {
			fmt.Printf("Файл %s уже на узле %s (total_hash совпал) — отправка не нужна\n", name, nodeURL)
			skipped++
			continue
		}
		// [MANIFEST_DIFF]: сверяем манифесты и шлём только недостающие куски.
		remote, haveRemote := fetchRemoteManifest(nodeURL, name)
		var toSend []int
		if haveRemote {
			missing, differing := manifestDiffPlan(manifest, remote)
			toSend = append(append([]int{}, missing...), differing...)
			if len(toSend) == 0 {
				fmt.Printf("[MANIFEST_DIFF] узел %s: расхождений нет — куски не шлём\n", nodeURL)
			} else {
				fmt.Printf("[MANIFEST_DIFF] узел %s: недостаёт/отличается %d кусков\n", nodeURL, len(toSend))
			}
		}
		for _, frag := range manifest.Fragments {
			if haveRemote && !intInSlice(frag.Index, toSend) {
				continue // кусок уже есть у узла
			}
			fdata, err := os.ReadFile(frag.Path)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Не удалось прочитать фрагмент: %v\n", err)
				os.Exit(1)
			}
			// [PIECE_HASH]/[PIECE_VERIFY_ON_WRITE]/[NONCE_FRAG]: кусок с хешем и нонсом.
			body, err := putFragment(nodeURL, name, frag.Index, fdata, frag.Hash)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Ошибка отправки фрагмента %d на %s: %v\n", frag.Index, nodeURL, err)
				nodeOK = false
				failed = append(failed, nodeURL)
				break
			}
			if string(body) != frag.Hash {
				fmt.Fprintf(os.Stderr, "Узел %s вернул другой хеш для фрагмента %d — передача искажена!\n", nodeURL, frag.Index)
				os.Exit(1)
			}
			fmt.Printf("Фрагмент %d отправлен (%d байт), хеш совпал\n", frag.Index, frag.Size)
		}

		if !nodeOK {
			continue
		}
		if _, err := putFile(fmt.Sprintf("%s/manifest/%s", nodeURL, name), data); err != nil {
			fmt.Fprintf(os.Stderr, "Ошибка отправки манифеста на %s: %v\n", nodeURL, err)
			failed = append(failed, nodeURL)
			continue
		}
		fmt.Printf("Файл %s полностью на узле %s\n", name, nodeURL)
	}
	// [FILE_DEDUP] сводка: все узлы уже хранили файл — ноль записей в сеть
	if skipped == len(nodes) {
		fmt.Printf("Файл %s уже есть на всех %d узлах — ничего не отправлено\n", name, skipped)
		return
	}
	// [PUSH-TOLERANT] сводка доставки
	if len(failed) == len(nodes) {
		fmt.Fprintf(os.Stderr, "Ни один узел не принял файл\n")
		os.Exit(1)
	}
	if len(failed) > 0 {
		fmt.Printf("Доставлено на %d из %d узлов; недоступны: %v\n", len(nodes)-len(failed), len(nodes), failed)
	}
}

func fetchWithFallback(nodes []string, suffix string) ([]byte, error) {
	var lastErr error
	for _, nodeURL := range nodes {
		if err := ssrfBlockedURL(nodeURL); err != nil { // [SSRF_GUARD] кубик 84
			lastErr = err
			continue
		}
		req, err := http.NewRequest(http.MethodGet, nodeURL+suffix, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("X-Custos-Peer", localNodeID()) // представляемся белому списку
		SetHandshake(req)
		// [TLS] используем глобальный клиент
		resp, err := custosHTTPClient.Do(req)
		if err != nil {
			fmt.Printf("Узел %s недоступен, пробую следующий...\n", nodeURL)
			lastErr = err
			continue
		}
		if resp.StatusCode != 200 {
			resp.Body.Close()
			lastErr = fmt.Errorf("код %d от %s", resp.StatusCode, nodeURL)
			continue
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		fmt.Printf("Ответ получен от %s\n", nodeURL)
		return data, nil
	}
	return nil, lastErr
}

func pullFile(nodes []string, name, outPath string) {
	data, err := fetchWithFallback(nodes, "/manifest/"+name)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка получения манифеста: %v\n", err)
		os.Exit(1)
	}
	var manifest Manifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка разбора манифеста: %v\n", err)
		os.Exit(1)
	}

	dir := filepath.Join(os.TempDir(), "custos_pull_"+name)
	os.MkdirAll(dir, 0755)

	for _, frag := range manifest.Fragments {
		rdata, err := fetchWithFallback(nodes, fmt.Sprintf("/fragment/%s/%d", name, frag.Index))
		if err != nil {
			fmt.Fprintf(os.Stderr, "Фрагмент %d не скачался ни с одного узла: %v\n", frag.Index, err)
			os.Exit(1)
		}
		if int64(len(rdata)) != frag.Size {
			fmt.Fprintf(os.Stderr, "Фрагмент %d недополучен: %d из %d байт\n", frag.Index, len(rdata), frag.Size)
			os.Exit(1)
		}
		h := sha256.Sum256(rdata)
		got := fmt.Sprintf("%x", h[:])
		if got != frag.Hash {
			fmt.Fprintf(os.Stderr, "Хеш фрагмента %d не совпал: %s ≠ %s\n", frag.Index, got, frag.Hash)
			os.Exit(1)
		}
		fpath := filepath.Join(dir, fmt.Sprintf("part_%04d.bin", frag.Index))
		os.WriteFile(fpath, rdata, 0644)
		fmt.Printf("Фрагмент %d скачан (%d байт), хеш совпал\n", frag.Index, len(rdata))
	}

	// [CARD_KEK] разворачиваем DEK носителем (картой), если манифест зашифрован.
	var dek []byte
	var prov cryptoprovider.Provider
	if manifest.Cipher != "" {
		var derr error
		dek, derr = unwrapDEKFromManifest(manifest.WrappedDEK, manifest.DEKNonce)
		if derr != nil {
			fmt.Fprintf(os.Stderr, "[CARD_KEK] DEK не развёрнут (нужна карта и PIN): %v\n", derr)
			os.Exit(1)
		}
		prov, derr = shardCipher(manifest.Cipher)
		if derr != nil {
			fmt.Fprintf(os.Stderr, "[CARD_KEK] шифр недоступен: %v\n", derr)
			os.Exit(1)
		}
	}

	out, err := os.Create(outPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка создания файла: %v\n", err)
		os.Exit(1)
	}
	defer out.Close()

	for _, frag := range manifest.Fragments {
		fdata, err := os.ReadFile(filepath.Join(dir, fmt.Sprintf("part_%04d.bin", frag.Index)))
		if err != nil {
			fmt.Fprintf(os.Stderr, "Не удалось открыть локальный фрагмент: %v\n", err)
			os.Exit(1)
		}
		plain := fdata
		if manifest.Cipher != "" {
			nonce, nerr := hex.DecodeString(frag.Nonce)
			if nerr != nil {
				fmt.Fprintf(os.Stderr, "[CARD_KEK] нонс фрагмента %d не разобран: %v\n", frag.Index, nerr)
				os.Exit(1)
			}
			pt, derr := prov.Decrypt(dek, nonce, fdata, nil)
			if derr != nil {
				fmt.Fprintf(os.Stderr, "[CARD_KEK] расшифровка фрагмента %d не удалась: %v\n", frag.Index, derr)
				os.Exit(1)
			}
			plain = pt
		}
		out.Write(plain)
	}
	fmt.Printf("Сборка завершена: %s\n", outPath)
	// [TOTAL_HASH] сверка собранного файла с манифестом (идея №2)
	if manifest.TotalHash != "" {
		vf, err := os.Open(outPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Не удалось открыть собранный файл для сверки: %v\n", err)
			os.Exit(1)
		}
		vh := sha256.New()
		io.Copy(vh, vf)
		vf.Close()
		got := fmt.Sprintf("%x", vh.Sum(nil))
		if got != manifest.TotalHash {
			os.Remove(outPath)
			fmt.Fprintf(os.Stderr, "СВЕРКА ЦЕЛОГО ПРОВАЛЕНА: собран %s, в манифесте %s. Битый файл удалён\n", got, manifest.TotalHash)
			os.Exit(1)
		}
		fmt.Printf("Сверка целого пройдена: %s...\n", got[:16])
	} else {
		fmt.Println("Внимание: манифест без total_hash (старый формат) — сверка целого пропущена")
	}
}

func incomingDir(cfg Config, name string) string {
	return filepath.Join(cfg.StoragePath, "incoming", name)
}

// usedSpace — сколько байт реально занято в shards.
// Жёсткие ссылки не копируют байты, поэтому incoming не считаем.
func usedSpace(cfg Config) int64 {
	shardsDir := filepath.Join(cfg.StoragePath, "shards")
	files, _ := os.ReadDir(shardsDir)
	var total int64
	for _, f := range files {
		if f.IsDir() {
			continue
		}
		if stat, err := os.Stat(filepath.Join(shardsDir, f.Name())); err == nil {
			total += stat.Size()
		}
	}
	return total
}

// storageLimitBytes — единая точка истины для лимита хранения (в байтах).
// Если max_storage_mb задан (> 0), он приоритетнее max_storage_gb.
func storageLimitBytes(cfg Config) int64 {
	if cfg.MaxStorageMB > 0 {
		return cfg.MaxStorageMB * 1024 * 1024
	}
	return int64(cfg.MaxStorageGB) * 1024 * 1024 * 1024
}

// storageMu — защита от овердрафта при параллельных push:
// проверка лимита и запись фрагмента происходят атомарно.
var storageMu sync.Mutex

// storeShard — кладёт фрагмент по хешу.
// Дубликат место не занимает, поэтому проверка лимита стоит ПОСЛЕ os.Stat.
func storeShard(cfg Config, data []byte) (hash, shardPath string, isDup bool, err error) {
	h := sha256.Sum256(data)
	hash = fmt.Sprintf("%x", h[:])
	shardsDir := filepath.Join(cfg.StoragePath, "shards")
	if err := os.MkdirAll(shardsDir, 0755); err != nil {
		return hash, shardPath, false, err
	}
	shardPath = filepath.Join(shardsDir, hash)
	if _, err := os.Stat(shardPath); err == nil {
		return hash, shardPath, true, nil
	}

	storageMu.Lock()
	defer storageMu.Unlock()

	// повторная проверка: пока ждали мьютекс, дубликат мог успеть появиться
	if _, err := os.Stat(shardPath); err == nil {
		return hash, shardPath, true, nil
	}

	limit := storageLimitBytes(cfg)
	current := usedSpace(cfg)
	if current+int64(len(data)) > limit {
		return hash, shardPath, false, fmt.Errorf("превышен лимит хранения: %d байт (занято %d байт, добавляем %d)", limit, current, len(data))
	}

	// [ATOMIC_WRITE] кубик 77: шард кладём через temp + fsync + rename.
	if err := atomicWriteFile(shardPath, data, 0644); err != nil {
		return hash, shardPath, false, err
	}

	// страховка: если занято больше лимита — откатываем свой фрагмент
	if usedSpace(cfg) > limit {
		os.Remove(shardPath)
		return hash, shardPath, false, fmt.Errorf("перелив после записи: фрагмент удалён, лимит %d байт", limit)
	}

	return hash, shardPath, false, nil
}

func serveNode(cfg Config) {
	nodeStartTime = time.Now() // [METRICS_ENDPOINT] точка отсчёта аптайма узла
	startupSelfTest(cfg)       // [STARTUP_SELFTEST]: дешёвые проверки среды до рождения узла
	refreshTimeGuard(cfg)      // [TIME_GUARD] кубик 61: сверка часов с сетью
	hidOriginBaseline()        // [HID_ORIGIN] кубик 58: эталон доверенного ввода
	hidOriginWatch(make(chan struct{}))
	// [SCRUB_MODE]: ночной пересчёт хешей кусков; битые уходят в PHOENIX.
	startScrubLoop(cfg, make(chan struct{}))
	// [CPU_CAP/MEM_CAP/IO_CAP/TEMP_CAP]: вердикт по железу каждые 5 с.
	startCapLoop(cfg, cfg.StoragePath, make(chan struct{}))
	if current := usedSpace(cfg); current > storageLimitBytes(cfg) {
		fmt.Println("[WARN] Хранилище уже переполнено:", current, "байт при лимите", storageLimitBytes(cfg), "байт")
	}

	mux := http.NewServeMux()

	// custos: limiter_init
	rateLimiter := limiter.NewRateLimiter(60, time.Minute)
	connLimiter := limiter.NewConnLimiter(20)
	connGuard := limiter.NewConnGuard(20)
	// custos: hwmon — занятость канала в телеметрию/монитор: сколько соединений висит
	hwmon.SetConnCounter(connGuard.Active)
	// [FD_EXHAUST] кубик 78, слой 4: метрика открытых дескрипторов (отказ новым
	// при 80% лимита — в fdGuard ниже).
	startFDMetrics(make(chan struct{}))
	go rateLimiter.Cleanup(time.Minute)
	mux.Handle("POST /proof", newProofHandler(cfg)) // custos: [PROOF_WIRE]
	// custos: status-telemetry — /status отдаёт телеметрию с uptime и ёмкостью
	mux.HandleFunc("GET /status", handleStatusCross)
	mux.HandleFunc("GET /peers", handlePeers)                                                                     // [PEER_EXCHANGE] кубик 28: таблица адресов пиров
	mux.HandleFunc("GET /inventory", func(w http.ResponseWriter, r *http.Request) { handleInventory(w, r, cfg) }) // [INVENTORY]
	// [TIME_GUARD] кубик 61: сосед спрашивает наши часы (со сдвигом сети).
	mux.HandleFunc("GET /time", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"unix":%d}`, nowUnix())
	})

	// [SPEED_TEST] кубик 88: замер канала узел→узел и задержки. Оба маршрута
	// под withWhitelist (весь mux обёрнут) — незнакомый пир получает 403 до входа.
	mux.HandleFunc("GET /speedtest", handleSpeedTest)
	mux.HandleFunc("GET /ping", handlePing)

	// [METRICS_ENDPOINT]: /metrics в формате Prometheus — занято/лимит, шарды,
	// ошибки, дескрипторы, железо и вердикт caps. Под withWhitelist: для своих.
	mux.HandleFunc("GET /metrics", handleMetrics(cfg))

	// [MANIFEST_REPLICA]: копии манифестов на узлах (дыра ransomware №20 —
	// манифесты, как и данные, не должны жить в единственном экземпляре).
	mux.HandleFunc("PUT /manifest-replica/{name}", handlePutManifestReplica(cfg))
	mux.HandleFunc("GET /manifest-replica/{name}", handleGetManifestReplica(cfg))
	mux.HandleFunc("GET /manifest-replica", handleListManifestReplica(cfg))

	mux.HandleFunc("PUT /manifest/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if err := nameSanity(name); err != nil { // [NAME_SANITY] кубик 64
			logDetail("NAME_SANITY", err)
			httpErr(w, http.StatusBadRequest, "bad request")
			return
		}
		dir := incomingDir(cfg, name)
		os.MkdirAll(dir, 0755)
		r.Body = http.MaxBytesReader(w, r.Body, maxManifestBytes(cfg)) // [INPUT_SIZE_CAP] кубик 82
		data, err := io.ReadAll(r.Body)
		if err != nil {
			logDetail("INPUT_SIZE_CAP", err)
			httpErr(w, http.StatusRequestEntityTooLarge, "manifest too large")
			return
		}
		var m Manifest
		if err := decodeStrict(data, &m); err != nil { // [DESER_GUARD] кубик 81
			logDetail("DESER_GUARD", err)
			httpErr(w, http.StatusBadRequest, "invalid manifest")
			return
		}
		// [OWNER_SIGN_MANIFEST] кубик 17: подпись владельца над телом манифеста.
		if present, ok := verifyManifestSignature(m); present && !ok {
			logDetail("OWNER_SIGN_MANIFEST", fmt.Errorf("подпись владельца не сходится"))
			httpErr(w, http.StatusForbidden, "bad owner signature")
			return
		} else if !present && cfg.RequireOwnerSign {
			httpErr(w, http.StatusForbidden, "manifest signature required")
			return
		}
		// [FS_TIME_TRAP] кубик 63: монотонный счётчик версий — версия обязана
		// расти; метка времени из будущего — алерт, а не «свежее».
		if err := applyManifestVersionTrap(dir, &m, nowUnix()); err != nil {
			logDetail("FS_TIME_TRAP", err)
			httpErr(w, http.StatusConflict, "stale manifest")
			return
		}
		// [VERSIONS_LOCK]/[CHAIN_OF_HASH]/[VERSION_FORK]: сцепка версий.
		if err := applyManifestChain(dir, &m); err != nil {
			logDetail("VERSIONS_LOCK", err)
			httpErr(w, http.StatusConflict, "version conflict")
			return
		}
		for i := range m.Fragments {
			m.Fragments[i].Path = filepath.Join(dir, fmt.Sprintf("part_%04d.bin", m.Fragments[i].Index))
		}
		mData, _ := json.MarshalIndent(m, "", "  ")
		if werr := atomicWriteFile(filepath.Join(dir, "manifest.json"), mData, 0644); werr != nil { // [ATOMIC_WRITE] 77
			logDetail("ATOMIC_WRITE", werr)
			httpErr(w, http.StatusInternalServerError, "write failed")
			return
		}
		w.WriteHeader(201)
		fmt.Fprintf(w, "манифест принят: %d фрагментов\n", len(m.Fragments))
		fmt.Printf("[узел :%d] принят манифест %s (%d фрагментов)\n", cfg.Port, name, len(m.Fragments))
	})

	mux.HandleFunc("PUT /fragment/{name}/{index}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		idx := r.PathValue("index")
		if err := nameSanity(name); err != nil { // [NAME_SANITY] кубик 64
			logDetail("NAME_SANITY", err)
			httpErr(w, http.StatusBadRequest, "bad request")
			return
		}
		if _, ok := fragmentIndexOK(idx); !ok { // [NAME_SANITY] кубик 64: индекс — число
			httpErr(w, http.StatusBadRequest, "bad request")
			return
		}
		dir := incomingDir(cfg, name)
		os.MkdirAll(dir, 0755)
		r.Body = http.MaxBytesReader(w, r.Body, maxShardBytes(cfg)) // [INPUT_SIZE_CAP] кубик 82
		data, err := io.ReadAll(r.Body)
		if err != nil {
			logDetail("INPUT_SIZE_CAP", err)
			httpErr(w, http.StatusRequestEntityTooLarge, "shard too large")
			return
		}
		// [ENCRYPT_AT_REST]: узел не хранит открытый текст — при включённом
		// режиме шард, похожий на незашифрованный, отклоняется на входе.
		if err := atRestGuard(cfg, data); err != nil {
			logDetail("ENCRYPT_AT_REST", err)
			httpErr(w, http.StatusBadRequest, "plaintext shard rejected")
			return
		}
		// [PIECE_VERIFY_ON_WRITE]/[REPLAY_GUARD]: сверка хеша куска и одноразовость
		// нонса ДО записи на диск; повтор того же куска с тем же нонсом — 409.
		if err := verifyPieceOnWrite(r, data, nowUnix()); err != nil {
			logDetail("PIECE_GUARD", err)
			status := http.StatusBadRequest
			if strings.Contains(err.Error(), "REPLAY_GUARD") {
				status = http.StatusConflict
			}
			httpErr(w, status, "piece rejected")
			return
		}

		// [DEDUP_SHARDS]: сохраняем по хешу; дубликат не занимает место.
		hash, shardPath, isDup, err := storeShard(cfg, data)
		if err != nil {
			logDetail("LIMIT_CHECK", err) // [INFO_HYGIENE] кубик 85: детали — в лог узла
			httpErr(w, http.StatusRequestEntityTooLarge, "storage limit")
			return
		}
		if isDup {
			fmt.Printf("[DEDUP] фрагмент %s/%s уже лежит на узле (хеш %s…) — место не занято\n", name, idx, hash[:12])
		}

		// В папку файла кладём жёсткую ссылку на шард: копии байтов нет,
		// а GET /fragment работает по-старому.
		// [LINK_REFRESH]: старая ссылка не должна переживать новый фрагмент.
		// Перезаписываем всегда: если это тот же шард, удаление и пересоздание безвредны.
		partPath := filepath.Join(dir, "part_"+idx+".bin")
		os.Remove(partPath)
		if err := os.Link(shardPath, partPath); err != nil {
			// если ссылки не вышло (другой том и т.п.) — честная копия, как раньше
			if err := atomicWriteFile(partPath, data, 0644); err != nil { // [ATOMIC_WRITE] 77
				logDetail("ATOMIC_WRITE", err)
				httpErr(w, http.StatusInternalServerError, "write failed")
				return
			}
		}

		// [DEDUP_FIX]: дедуп доверяет хешу-имени, но файл на диске мог испортиться.
		// Если содержимое разошлось с именем — перезаписываем и пересоздаём ссылку.
		if isDup {
			if existing, rerr := os.ReadFile(shardPath); rerr == nil {
				h2 := sha256.Sum256(existing)
				if fmt.Sprintf("%x", h2[:]) != hash {
					if werr := atomicWriteFile(shardPath, data, 0644); werr == nil { // [ATOMIC_WRITE] 77
						os.Remove(partPath)
						if lerr := os.Link(shardPath, partPath); lerr != nil {
							_ = atomicWriteFile(partPath, data, 0644)
						}
						fmt.Printf("[DEDUP-FIX] шард %s был битый - восстановлен живыми данными\n", hash[:12])
					}
				}
			}
		}
		if isDup {
			w.WriteHeader(200)
		} else {
			w.WriteHeader(201)
		}
		fmt.Fprintf(w, "%s", hash)
		fmt.Printf("[узел :%d] принят фрагмент %s/%s (%d байт)\n", cfg.Port, name, idx, len(data))
	})

	mux.HandleFunc("GET /fragment/{name}/{index}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		idx := r.PathValue("index")
		if nameSanity(name) != nil { // [NAME_SANITY] кубик 64
			httpErr(w, http.StatusBadRequest, "bad request")
			return
		}
		if _, ok := fragmentIndexOK(idx); !ok {
			httpErr(w, http.StatusBadRequest, "bad request")
			return
		}
		// [PATH_JAIL] кубик 65: путь обязан остаться внутри корня хранилища.
		path, jerr := jailPath(cfg.StoragePath, filepath.Join("incoming", name, "part_"+idx+".bin"))
		if jerr != nil {
			logDetail("PATH_JAIL", jerr)
			httpErr(w, http.StatusBadRequest, "bad request")
			return
		}
		f, err := os.Open(path)
		if err != nil {
			httpErr(w, http.StatusNotFound, "not found")
			return
		}
		defer f.Close()
		w.Header().Set("Content-Type", "application/octet-stream")
		io.Copy(w, f)
	})

	mux.HandleFunc("GET /manifest/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if nameSanity(name) != nil { // [NAME_SANITY] кубик 64
			httpErr(w, http.StatusBadRequest, "bad request")
			return
		}
		// [PATH_JAIL] кубик 65
		path, jerr := jailPath(cfg.StoragePath, filepath.Join("incoming", name, "manifest.json"))
		if jerr != nil {
			logDetail("PATH_JAIL", jerr)
			httpErr(w, http.StatusBadRequest, "bad request")
			return
		}
		data, err := os.ReadFile(path)
		if err != nil {
			httpErr(w, http.StatusNotFound, "not found")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(data)
	})

	// [MULTI_NODE] кубик 51: привязка к конкретному адресу (loopback 127.0.0.2+), иначе все интерфейсы
	addr := fmt.Sprintf(":%d", cfg.Port)
	if cfg.BindHost != "" {
		addr = net.JoinHostPort(cfg.BindHost, strconv.Itoa(cfg.Port))
	}
	fmt.Printf("[INFO] Режим сети: %s. M1 шепчет: «Я не перегреюсь. И ты всё делаешь правильно»\n", cfg.Mode)
	if cfg.TLSCert != "" && cfg.TLSKey != "" {
		fmt.Printf("TLS включен: сертификат %s\n", cfg.TLSCert)
	} else {
		fmt.Println("TLS выключен: трафик идет открытым текстом")
	}
	fmt.Printf("Сервер узла слушает на порту %d...\n", cfg.Port)
	mux.HandleFunc("/hashes", handleHashes) // custos: cross — снимок хранилища для CROSS_AUDIT (whitelist оборачивает весь mux)

	// [FD_EXHAUST] кубик 78, слой 3: таймауты http.Server — медленные и брошенные
	// соединения умирают сами, освобождая дескрипторы.
	// [HEADER_STRICT] кубик 70 — отклонение неоднозначных запросов до whitelist.
	// [INPUT_SIZE_CAP] кубик 82 — потолок размера заголовков.
	// [ATTEST_HANDSHAKE] кубик 55: аттестация доступна ДО белого списка — узел-кандидат
	// ещё не свой. Два маршрута вынесены в корневой mux; остальное — под whitelist.
	root := http.NewServeMux()
	root.HandleFunc("GET /attest/challenge", handleAttestChallenge)
	root.HandleFunc("POST /attest", handleAttest)
	// [NODE_DIRECTORY] кубик 29: каталог открыт — анонс принимается у кого угодно
	// по подписи Ed25519 (участие открытое), размещение остаётся личным решением.
	root.HandleFunc("GET /directory", handleDirectory)
	root.HandleFunc("POST /announce", handleAnnounce)
	root.Handle("/", withWhitelist(mux, cfg))

	// [Фаза 7] конвейер наблюдаемости и устойчивости (снаружи внутрь):
	// GRACEFUL_STOP → счёт 5xx → PANIC_RECOVER → FD_EXHAUST → HEADER_STRICT →
	// CAPS (ресурсы) → TASK_LIMIT → лимитер (бан/окно/соединения) → маршруты.
	handler := drainingGuard(errorTracking(panicRecover(
		fdGuard(headerStrict(capGuard(taskLimitGuard(int64(cfg.TaskLimit), limiter.Guard(connLimiter, banTracker, rateLimiter, root))))))))

	srv := &http.Server{
		Addr: addr,
		// [FD_EXHAUST] кубик 78, слой 4: при 80% дескрипторов — отказ новым до
		// входа в whitelist, чтобы не упасть посреди записи.
		Handler:           handler,
		ConnState:         connGuard.OnState,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	// [MULTI_NODE] кубик 51 + [GRACEFUL_STOP]: слушаем на готовом listener-е,
	// чтобы по сигналу не рвать соединения, а дописать текущие куски.
	ln, lerr := net.Listen("tcp", addr)
	if lerr != nil {
		fmt.Fprintf(os.Stderr, "Ошибка сервера: %v\n", lerr)
		os.Exit(1)
	}
	if cfg.MTLS {
		// [KEY_HIERARCHY] кубик 53: серт узла — двойной в режиме брака, иначе одиночный
		cert, cerr := nodeTLSCert()
		if cerr != nil {
			fmt.Fprintf(os.Stderr, "[MTLS] серт не собран: %v\n", cerr)
			os.Exit(1)
		}
		srv.TLSConfig = &tls.Config{
			Certificates: []tls.Certificate{cert},
			ClientAuth:   tls.RequireAnyClientCert, // проверку делаем сами по NodeID
			VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
				return verifyPeerPinned(raw, cfg.TrustedNodes)
			},
		}
		fmt.Println("[MTLS] взаимный TLS включён (pinning по NodeID, CA не нужен)")
		serveWithGracefulStop(srv, ln, true, "", "")
		return
	}
	if cfg.TLSCert != "" && cfg.TLSKey != "" {
		serveWithGracefulStop(srv, ln, true, cfg.TLSCert, cfg.TLSKey)
		return
	}
	serveWithGracefulStop(srv, ln, false, "", "")
}

// [INVENTORY] снимок хранилища узла: файлы, фрагменты, целость.
// По умолчанию — наличие и размер; полная сверка хешей — по ?verify=1 (дорого).
func handleInventory(w http.ResponseWriter, r *http.Request, cfg Config) {
	type fragInfo struct {
		Index int    `json:"index"`
		Size  int64  `json:"size"`
		Ok    bool   `json:"ok"`
		Note  string `json:"note,omitempty"`
	}
	type fileInfo struct {
		Name      string     `json:"name"`
		TotalSize int64      `json:"total_size"`
		TotalHash string     `json:"total_hash,omitempty"`
		Fragments []fragInfo `json:"fragments"`
		Complete  bool       `json:"complete"`
	}
	resp := struct {
		NodeID string     `json:"node_id"`
		Used   int64      `json:"used_bytes"`
		Limit  int64      `json:"limit_bytes"`
		Files  []fileInfo `json:"files"`
	}{NodeID: localNodeID(), Used: usedSpace(cfg), Limit: storageLimitBytes(cfg)}
	incoming := filepath.Join(cfg.StoragePath, "incoming")
	if entries, err := os.ReadDir(incoming); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			mData, rerr := os.ReadFile(filepath.Join(incoming, e.Name(), "manifest.json"))
			if rerr != nil {
				continue
			}
			var m Manifest
			if json.Unmarshal(mData, &m) != nil {
				continue
			}
			fi := fileInfo{Name: e.Name(), TotalSize: m.TotalSize, TotalHash: m.TotalHash, Complete: true}
			for _, frag := range m.Fragments {
				fi2 := fragInfo{Index: frag.Index, Size: frag.Size, Ok: true}
				// на узле ссылки называются part_<N>.bin без ведущих нулей (PUT/GET /fragment)
				partPath := filepath.Join(incoming, e.Name(), fmt.Sprintf("part_%d.bin", frag.Index))
				st, serr := os.Stat(partPath)
				switch {
				case serr != nil:
					fi2.Ok, fi2.Note, fi.Complete = false, "нет файла", false
				case st.Size() != frag.Size:
					fi2.Ok, fi2.Note, fi.Complete = false, "размер не совпал", false
				case r.URL.Query().Get("verify") == "1":
					if data, rerr := os.ReadFile(partPath); rerr == nil {
						h := sha256.Sum256(data)
						if fmt.Sprintf("%x", h[:]) != frag.Hash {
							fi2.Ok, fi2.Note, fi.Complete = false, "хеш не совпал", false
						}
					}
				}
				fi.Fragments = append(fi.Fragments, fi2)
			}
			resp.Files = append(resp.Files, fi)
		}
	}
	// [CASE_POLICY] кубик 67: имена, различающиеся только регистром, — разные записи.
	if !cfg.CaseSensitiveNames {
		names := make([]string, 0, len(resp.Files))
		for _, f := range resp.Files {
			names = append(names, f.Name)
		}
		for _, pair := range caseCollisions(names) {
			fmt.Printf("[WARN] CASE_POLICY (67): имена различаются только регистром: %q / %q\n", pair[0], pair[1])
		}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

// runStatus — клиентская сводка по узлам: что лежит и цело ли.
func runStatus(nodes []string) {
	if len(nodes) == 0 {
		var err error
		nodes, err = readNodes()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Ошибка: %v\n", err)
			os.Exit(1)
		}
	}
	for _, nodeURL := range nodes {
		data, err := fetchWithFallback([]string{nodeURL}, "/inventory")
		if err != nil {
			fmt.Printf("--- %s: недоступен или старый узел (%v)\n", nodeURL, err)
			continue
		}
		var inv struct {
			NodeID string `json:"node_id"`
			Used   int64  `json:"used_bytes"`
			Limit  int64  `json:"limit_bytes"`
			Files  []struct {
				Name      string `json:"name"`
				TotalSize int64  `json:"total_size"`
				Complete  bool   `json:"complete"`
				Fragments []struct {
					Index int  `json:"index"`
					Ok    bool `json:"ok"`
				} `json:"fragments"`
			} `json:"files"`
		}
		if json.Unmarshal(data, &inv) != nil {
			fmt.Printf("--- %s: ответ не разобран\n", nodeURL)
			continue
		}
		fmt.Printf("--- %s (%s): занято %d из %d байт, файлов %d\n", nodeURL, inv.NodeID, inv.Used, inv.Limit, len(inv.Files))
		for _, f := range inv.Files {
			mark := "OK"
			if !f.Complete {
				mark = "НЕПОЛНЫЙ"
			}
			fmt.Printf("    %s: %d байт, фрагментов %d [%s]\n", f.Name, f.TotalSize, len(f.Fragments), mark)
		}
	}
}

func printHelp() {
	fmt.Println("Custos — распределённое хранилище. Любой экземпляр — узел; клиентские команды работают везде.")
	fmt.Println("  ./custos watchdog [serve]         — сторож: поднимает узел после падения (WATCHDOG)")
	fmt.Println("Команды:")
	fmt.Println("  ./custos serve                    — запустить приём запросов (порт из конфига)")
	fmt.Println("  ./custos /путь/к/файлу            — разрезать файл на фрагменты")
	fmt.Println("  ./custos restore манифест выход   — собрать файл из локальных фрагментов")
	fmt.Println("  ./custos nodes узел1 [узел2 ...]  — сохранить список узлов")
	fmt.Println("  ./custos push файл [узлы]         — отправить (без узлов → nodes.txt)")
	fmt.Println("  ./custos pull имя выход [узлы]    — забрать (без узлов → nodes.txt)")
	fmt.Println("  ./custos status [узлы]           — сводка хранилищ (что лежит, цело ли)")
	fmt.Println("  ./custos speedtest [узлы] [disk] — замер канала/задержки до узлов и (disk) диска")
	fmt.Println("  ./custos key-hier                 — иерархия ключей: брак двух носителей, NodeID, двойная подпись")
	fmt.Println("  ./custos identity                 — живая идентичность узла (одиночная или брак двух носителей)")
	fmt.Println("  ./custos card-test                — смарт-карта как носитель (APDU-контракт, эмулятор без железа)")
	fmt.Println("  ./custos kek-info                 — ключ шифрования данных (KEK) в носителе: обёртка DEK")
	fmt.Println("  ./custos encrypt файл [выход.cse] — шифрование на клиенте: PIN + три слова (CSE_CLIENT_ENCRYPT)")
	fmt.Println("  ./custos decrypt контейнер [выход] — расшифровать контейнер CSE локально (PIN + три слова)")
	fmt.Println("  ./custos place манифест [узлы]   — план размещения шардов по репутации и месту (CSE_NODE_POLICY)")
	fmt.Println("  ./custos list-placement [узлы]   — ранжирование узлов: аптайм, свободное место, оценка")
	fmt.Println("  ./custos at-rest-check [каталог]  — аудит хранилища: нет ли на диске открытого текста")
	fmt.Println("  ./custos peers [узлы]             — обмен адресами узлов (PEER_EXCHANGE): NodeID → адрес")
	fmt.Println("  ./custos attest <узел>            — доказать свой NodeID удалённому узлу (ATTEST_HANDSHAKE)")
	fmt.Println("  ./custos trust <node_id> [--words] — допустить узел в белый список после аттестации")
	fmt.Println("  ./custos pending                  — список ожидающих аттестаций")
	fmt.Println("  ./custos directory [узлы]         — каталог подписанных анонсов узлов (NODE_DIRECTORY)")
	fmt.Println("  ./custos announce [узлы]          — подписать свой анонс и разослать узлам (NODE_DIRECTORY)")
	fmt.Println("  ./custos reputation [узлы]        — локальный индекс репутации узлов (REPUTATION_INDEX)")
	fmt.Println("  ./custos live [узлы]              — heartbeat живых узлов, анти-Сибилл (NODE_COUNTER)")
	fmt.Println("  ./custos recovery20 {new|id|reseed} — 20 слов: корень восстановления (RECOVERY_20)")
	fmt.Println("  ./custos key-carrier [select <type>|rebind] — носитель ключа узла: выбор карты (KEY_CARRIER)")
	fmt.Println("  ./custos unpack архив.zip каталог — распаковать архив с лимитами (UNPACK_LIMIT/ZIP_SLIP)")
	fmt.Println("  ./custos scrub [каталог] [--repair] — ночной пересчёт хешей кусков, битые → PHOENIX (SCRUB_MODE)")
	fmt.Println("  ./custos copy-check [K] [узлы]   — минимум K живых копий на кусок, тихая докачка (COPY_CHECK)")
	fmt.Println("  ./custos versions <имя>          — версии файла как виртуальная папка (VERSION_FORK/VERSIONS_LOCK)")
	fmt.Println("  ./custos diff <манифест|имя> [узлы] — какие куски придётся досылать (MANIFEST_DIFF)")
	fmt.Println("  ./custos replicate <манифест.json> [узлы] — разложить копии манифеста (MANIFEST_REPLICA)")
	fmt.Println("  ./custos manifest-recover <имя> <выход> [узлы] — восстановить манифест из реплики")
	fmt.Println("  ./custos erasure-split <файл> <N> <P> <каталог> — N данных + P чётности (ERASURE_CODE)")
	fmt.Println("  ./custos erasure-join <каталог> <выход> — собрать из любых N из M шардов")
	fmt.Println("  ./custos erasure-demo            — самопроверка N-из-M (ERASURE_CODE)")
}

// custos: monitor_start_runtime
func startMonitor(cfg Config) {
	// [STARTUP_SELFTEST] каталог хранилища мог ещё не существовать (serve
	// создаёт его позже): создаём до открытия лога, иначе монитор молча не пишет.
	if cfg.StoragePath != "" {
		if err := os.MkdirAll(cfg.StoragePath, 0755); err != nil {
			fmt.Fprintf(os.Stderr, "[MONITOR] не удалось создать каталог хранилища %s (%v)\n", cfg.StoragePath, err)
		}
	}
	// [LOG_ROTATE]: журнал монитора ротируется по размеру, старые ротации
	// сжимаются gzip и удаляются по возрасту — файл не растёт вечно.
	lw, err := logrotate.New(filepath.Join(cfg.StoragePath, "monitor.jsonl"), monitorLogOptions(cfg))
	if err != nil {
		fmt.Fprintf(os.Stderr, "[MONITOR] лог недоступен (%v) — монитор не пишет\n", err)
		return
	}
	// custos: hwmon — железо узла (температура, нагрузка, память, диск, канал)
	// пишется в тот же снимок, что и хеши файлов.
	m := monitor.New(30*time.Second, []string{nodesPath(), configPath()}, lw)
	m.EnableHardware(cfg.StoragePath)
	m.Start(make(chan struct{}))
}

// monitorLogOptions — параметры [LOG_ROTATE] из конфига (нули → дефолты:
// 64 МБ на файл, ротации живут 14 дней, старые сжимаются gzip).
func monitorLogOptions(cfg Config) logrotate.Options {
	maxMB := cfg.LogMaxMB
	if maxMB <= 0 {
		maxMB = 64
	}
	days := cfg.LogMaxDays
	if days <= 0 {
		days = 14
	}
	return logrotate.Options{
		MaxBytes: int64(maxMB) * 1024 * 1024,
		MaxAge:   time.Duration(days) * 24 * time.Hour,
		Compress: true,
	}
}

func main() {
	// [MULTI_NODE] кубик 51: снимаем --config до всего остального, задаём домашний каталог узла
	os.Args = parseConfigFlag(os.Args)
	var cfg Config
	haveCfg := false
	// путь к ключу узла берём из конфига (key_file), если он уже существует
	if _, err := os.Stat(configPath()); err == nil {
		// [STARTUP_SELFTEST] битый JSON не должен молча давать нулевой конфиг.
		loaded, lerr := loadConfigStrict()
		if lerr != nil {
			fmt.Fprintf(os.Stderr, "[FATAL] STARTUP_SELFTEST: %v\n", lerr)
			if len(os.Args) >= 2 && os.Args[1] == "serve" {
				os.Exit(1)
			}
		}
		cfg = loaded
		haveCfg = true
		if cfg.KeyPath != "" {
			keyPathOverride = expandPath(cfg.KeyPath)
		}
		// Смысловые инварианты (порт/лимит/режим): для serve — стоп.
		if verr := validateConfig(cfg); verr != nil {
			fmt.Fprintf(os.Stderr, "[FATAL] STARTUP_SELFTEST: %v\n", verr)
			if len(os.Args) >= 2 && os.Args[1] == "serve" {
				os.Exit(1)
			}
		}
	}
	// [KEY_ONLY_IN_CARRIER] ключ узла на диске запрещён по умолчанию: софт-носитель
	// включается только явным dev_soft_key (или env CUSTOS_DEV_SOFT_KEY=1).
	devSoftAllowed = cfg.DevSoftKey
	// [KEY_HIERARCHY] кубик 53: собираем идентичность узла (одиночную или брак) до всего прочего
	initIdentity(cfg)
	// [KEY_ONLY_IN_CARRIER] поднимаем носитель ключа узла (в бою — карта/Рутокен, не файл)
	if err := initNodeKey(cfg); err != nil {
		fmt.Fprintln(os.Stderr, "[KEY]", err)
		if len(os.Args) >= 2 && os.Args[1] == "serve" {
			os.Exit(1)
		}
	}
	if id := nodeID(); id != "" {
		fmt.Println("custos NodeID:", id)
	} else {
		fmt.Println("custos: ошибка ключа")
	}
	// [KEY_CARRIER] кубик 89: единый слой носителя ключа узла.
	if rebindRequested {
		if err := rebindKeyCarrier(&cfg); err != nil {
			fmt.Fprintf(os.Stderr, "[KEY_CARRIER] %v\n", err)
		}
	}
	if haveCfg {
		if err := checkKeyCarrier(cfg); err != nil {
			fmt.Fprintf(os.Stderr, "[KEY_CARRIER] %v\n", err)
			if len(os.Args) >= 2 && os.Args[1] == "serve" {
				os.Exit(1)
			}
		}
	}

	if !haveCfg {
		cfg = initConfig()
		showStatus(cfg)
		if len(os.Args) < 2 {
			return
		}
	} else {
		startMonitor(cfg)
		showStatus(cfg)
		// [EGRESS_LOCK]: белый список исходящих собираем ДО initTLS — DialContext
		// замка должен знать адреса своих узлов уже на первом соединении.
		configureEgressLock(cfg)
		initTLS(cfg) // [TLS] инициализация TLS-клиента
	}
	// [CARD_KEK] снимок режима ключа шифрования данных и шифра шардов
	cfgKeyMode = cfg.KeyMode
	cfgCipher = cfg.Cipher
	// [PEER_EXCHANGE] кубик 28: собственный адрес для объявления пирам + загрузка таблицы
	nodeSelfURL = selfURLFromConfig(cfg)
	peers.load()

	if len(os.Args) < 2 {
		printHelp()
		return
	}

	switch os.Args[1] {
	case "restore":
		if len(os.Args) < 4 {
			fmt.Println("Использование: ./custos restore /путь/к/manifest.json /путь/к/результату")
			os.Exit(1)
		}
		restoreFile(os.Args[2], os.Args[3])
	case "nodes":
		urls, pasteOK := stripPasteOK(os.Args[2:])
		if len(urls) < 1 {
			fmt.Println("Использование: ./custos nodes http://localhost:7500 [http://localhost:7501 ...] [--paste-ok]")
			os.Exit(1)
		}
		// [PASTE_SANITY] кубик 59: невидимые символы во вставленном списке узлов.
		if err := guardPastedInput(urls, pasteOK); err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			os.Exit(1)
		}
		// [CLIPBOARD_GUARD] кубик 60: превью вставленного адреса перед белым списком.
		for _, u := range urls {
			if !confirmValue("узел", u, pasteOK) {
				fmt.Fprintln(os.Stderr, "Отменено (CLIPBOARD_GUARD)")
				os.Exit(1)
			}
		}
		if err := writeNodes(urls); err != nil {
			fmt.Fprintf(os.Stderr, "Ошибка: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Сохранено: %s (%d узлов)\n", nodesPath(), len(urls))
	case "push":
		if len(os.Args) < 3 {
			fmt.Println("Использование: ./custos push /путь/к/файлу [узлы...]")
			os.Exit(1)
		}
		pushFile(os.Args[2], os.Args[3:])
	case "phoenix":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "использование: ./custos phoenix <имя файла>")
			os.Exit(1)
		}
		nodes, err := readNodes()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		// Сначала запускаем аудит, чтобы получить кворум эталонов
		fmt.Println("Запуск кросс-аудита для получения кворума...")
		cols, _ := GetAuditData(nodes)
		quorumHashes := GetQuorumHashes(cols)
		if len(quorumHashes) > 0 {
			fmt.Printf("Найдено %d шардов с кворумом эталонов.\n", len(quorumHashes))
		} else {
			fmt.Println("Кворум не найден (нужно ≥2 узлов с одинаковым шардом). Phoenix будет работать по манифесту.")
		}
		phoenixFile(nodes, os.Args[2], quorumHashes)
	case "cross":
		runCross(crossReadNodes("nodes.txt"))
	case "pull":
		if len(os.Args) < 4 {
			fmt.Println("Использование: ./custos pull имя выход [узлы...]")
			os.Exit(1)
		}
		name := os.Args[2]
		out := os.Args[3]
		nodes := os.Args[4:]
		if len(nodes) == 0 {
			var err error
			nodes, err = readNodes()
			if err != nil {
				fmt.Fprintf(os.Stderr, "Ошибка: %v\n", err)
				os.Exit(1)
			}
		}
		pullFile(nodes, strings.TrimSpace(name), out)
	case "proof":
		if len(os.Args) < 3 {
			fmt.Println("Использование: ./custos proof <hash-шарда> [узлы...]")
			os.Exit(1)
		}
		runProof(os.Args[2], os.Args[3:]) // custos: [PROOF_CLIENT]
	case "status":
		runStatus(os.Args[2:])
	case "speedtest":
		runSpeedTest(os.Args[2:]) // [SPEED_TEST] кубик 88: канал, задержка, диск
	case "key-split":
		if len(os.Args) < 3 {
			fmt.Println("Использование: ./custos key-split <файл> — разделить на 5 долей (нужны 3)")
			os.Exit(1)
		}
		if err := KeySplitCLI(os.Args[2]); err != nil {
			fmt.Fprintf(os.Stderr, "Ошибка: %v\n", err)
			os.Exit(1)
		}
	case "key-recover":
		shares, pasteOK := stripPasteOK(os.Args[2:])
		if len(shares) < 3 {
			fmt.Println("Использование: ./custos key-recover <share1.hex> <share2.hex> <share3.hex> [...] [--paste-ok] — восстановить из 3+ долей")
			os.Exit(1)
		}
		// [PASTE_SANITY] кубик 59: опасная команда — проверяем ввод на невидимые символы.
		if err := guardPastedInput(shares, pasteOK); err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			os.Exit(1)
		}
		if err := KeyRecoverCLI(shares); err != nil {
			fmt.Fprintf(os.Stderr, "Ошибка: %v\n", err)
			os.Exit(1)
		}
	case "key-hier":
		runKeyHier() // custos: [KEY_HIERARCHY]
	case "identity":
		runIdentityCheck() // custos: [KEY_HIERARCHY] кубик 53: самопроверка живой идентичности
	case "unpack":
		runUnpack(os.Args[2:]) // [UNPACK_LIMIT] 68 / [ZIP_SLIP] 86
	case "card-test":
		runCardTest() // custos: [CARD_APPLET]
	case "kek-info":
		runKEKInfo() // custos: [CARD_KEK] ключ шифрования данных в носителе
	case "encrypt":
		runCSEEncrypt(os.Args[2:]) // [CSE_CLIENT_ENCRYPT] кубик 32: шифрование на клиенте
	case "decrypt":
		runCSEDecrypt(os.Args[2:]) // [CSE_CLIENT_ENCRYPT] кубик 32: расшифровка локально
	case "place":
		runPlace(os.Args[2:]) // [CSE_NODE_POLICY] кубик 34: план размещения шардов
	case "list-placement":
		runListPlacement(os.Args[2:]) // [CSE_NODE_POLICY] кубик 34: ранжирование узлов
	case "at-rest-check":
		runAtRestCheck(os.Args[2:]) // [ENCRYPT_AT_REST]: аудит хранилища на plaintext
	case "peers":
		runPeers(os.Args[2:]) // [PEER_EXCHANGE] кубик 28: обмен адресами узлов
	case "attest":
		runAttest(os.Args[2:]) // [ATTEST_HANDSHAKE] кубик 55: доказать свой NodeID
	case "trust":
		runTrust(os.Args[2:]) // [ATTEST_HANDSHAKE] кубик 55: допуск узла в белый список
	case "pending":
		runPending() // [ATTEST_HANDSHAKE] кубик 55: ожидающие аттестации
	case "directory":
		runDirectory(os.Args[2:]) // [NODE_DIRECTORY] кубик 29: каталог подписанных анонсов
	case "announce":
		runAnnounce(os.Args[2:]) // [NODE_DIRECTORY] кубик 29: подписать и разослать свой анонс
	case "reputation":
		runReputation(os.Args[2:]) // [REPUTATION_INDEX] кубик 31: локальный рейтинг узлов
	case "live":
		runNodeCounter(os.Args[2:]) // [NODE_COUNTER]: heartbeat живых узлов, анти-Сибилл
	case "recovery20":
		runRecovery20(os.Args[2:]) // [RECOVERY_20] кубик 56: 20 слов, пересев ключа
	case "key-carrier":
		runKeyCarrier(os.Args[2:]) // [KEY_CARRIER] кубик 89: носитель ключа узла
	case "disk-full-drill":
		runDiskFullDrill() // [DISK_FULL_DRILL] кубик 73: тест переполнения диска
	case "scrub":
		runScrub(os.Args[2:]) // [SCRUB_MODE]: ночной пересчёт хешей, битые → PHOENIX
	case "copy-check":
		runCopyCheck(os.Args[2:]) // [COPY_CHECK]: минимум K живых копий, тихая докачка
	case "versions":
		runVersions(os.Args[2:]) // [VERSION_FORK]: версии как виртуальная папка
	case "diff":
		runDiff(os.Args[2:]) // [MANIFEST_DIFF]: просить только недостающие куски
	case "replicate":
		runReplicate(os.Args[2:]) // [MANIFEST_REPLICA]: репликация манифестов
	case "manifest-recover":
		runManifestRecover(os.Args[2:]) // [MANIFEST_REPLICA]: восстановить манифест из реплики
	case "erasure-split":
		runErasureSplit(os.Args[2:]) // [ERASURE_CODE]: N данных + P чётности
	case "erasure-join":
		runErasureJoin(os.Args[2:]) // [ERASURE_CODE]: собрать из любых N из M
	case "erasure-demo":
		runErasureDemo() // [ERASURE_CODE]: самопроверка N-из-M
	case "watchdog":
		runWatchdog(os.Args[2:]) // [WATCHDOG]: внешний сторож поднимает узел после падения
	case "serve":
		serveNode(cfg)
	// custos: [EASTER_EGG] кубик 42 — скажи имя шкафа, и он покажет копирайт
	case "credo", "copyright", "©", "custos":
		runCredo(os.Args[2:])
	default:
		splitFile(os.Args[1])
	}
}

// [PHOENIX]: проверка целостности и восстановление.
// Смерть узла не значит смерть файла: находим живой сид по хешу
// и доливаем копии туда, где фрагмент умер или испортился.
// Если передан quorumHashes (от CROSS_AUDIT), Phoenix использует кворум эталонов
// вместо доверия манифесту владельца (защита от испорченного манифеста).

// phoenixCheckFragment — какие узлы держат живую копию фрагмента.
// Если quorumHashes не пуст, проверяем наличие шарда с хешем из кворума,
// а не из манифеста (защита от "битого" манифеста).
func phoenixCheckFragment(nodes []string, name string, frag Fragment, quorumHashes map[string]string) (live, broken []string) {
	// Определяем, какой хеш считать "истинным" для этого шарда
	// Если есть кворум и он отличается от манифеста — доверяем кворуму
	expectedHash := frag.Hash
	if quorumHash, ok := quorumHashes[frag.Hash]; ok && quorumHash != frag.Hash {
		// Манифест говорит одно, сеть (кворум) другое. Доверяем сети.
		// Но для отчета нам нужно знать, какой хеш мы ищем.
		// frag.Hash — это то, что в манифесте. Мы ищем шард с именем frag.Hash,
		// но содержимое должно быть quorumHash.
		// Поскольку имя файла = хеш, то шард с именем quorumHash — это и есть эталон.
		// Но в манифесте он записан под именем frag.Hash.
		// Значит, нам нужно искать шард с именем frag.Hash, но проверять его хеш на quorumHash.
		// Или проще: искать шард с именем quorumHash (если он есть в сети).
		// Но в манифесте имя = frag.Hash. Значит, мы ищем шард, который лежит по пути shards/<frag.Hash>,
		// но его содержимое имеет хеш quorumHash.
		expectedHash = quorumHash
	}

	for _, nodeURL := range nodes {
		data, err := fetchWithFallback([]string{nodeURL}, fmt.Sprintf("/fragment/%s/%d", name, frag.Index))
		if err != nil {
			broken = append(broken, nodeURL)
			continue
		}
		h := sha256.Sum256(data)
		gotHash := fmt.Sprintf("%x", h[:])

		// Проверяем соответствие хешу (или кворумному хешу)
		if gotHash != expectedHash {
			fmt.Printf("  [БИТАЯ] %s: фрагмент %d — хеш не совпал (ожидание: %s, получено: %s)\n", nodeURL, frag.Index, expectedHash[:12], gotHash[:12])
			broken = append(broken, nodeURL)
			continue
		}
		live = append(live, nodeURL)
	}
	return live, broken
}

// phoenixFile — обходит манифест файла и чинит то, что умерло.
// Если quorumHashes не пуст, Phoenix сначала проверяет манифест на соответствие
// кворуму сети и исправляет его, если он "битый".
func phoenixFile(nodes []string, name string, quorumHashes map[string]string) {
	name = filepath.Base(name) // [PHOENIX-FIX] диспетчер передаёт путь — URL ломается
	data, err := fetchWithFallback(nodes, "/manifest/"+name)
	if err != nil {
		fmt.Fprintf(os.Stderr, "PHOENIX: манифест %s не добыт ни с одного узла: %v\n", name, err)
		os.Exit(1)
	}
	var manifest Manifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		fmt.Fprintf(os.Stderr, "PHOENIX: манифест не разбирается: %v\n", err)
		os.Exit(1)
	}

	// [QUORUM_REPAIR] Проверка и исправление манифеста по кворуму
	if len(quorumHashes) > 0 {
		manifestChanged := false
		for i, frag := range manifest.Fragments {
			if qHash, ok := quorumHashes[frag.Hash]; ok && qHash != frag.Hash {
				fmt.Printf("PHOENIX: Манифест битый для фрагмента %d! Сеть говорит %s, манифест %s. Исправляю...\n", frag.Index, qHash[:12], frag.Hash[:12])
				manifest.Fragments[i].Hash = qHash
				manifestChanged = true
			}
		}
		if manifestChanged {
			// Сохраняем исправленный манифест локально
			mPath := filepath.Join(stagingDir(name), "manifest.json")
			mData, _ := json.MarshalIndent(manifest, "", "  ")
			os.WriteFile(mPath, mData, 0644)
			fmt.Println("PHOENIX: Манифест обновлен и сохранен.")
			// Обновляем локальную переменную manifest
			data, _ = json.Marshal(manifest)
		}
	}

	repaired := 0
	for _, frag := range manifest.Fragments {
		fmt.Printf("Фрагмент %d (%s)...\n", frag.Index, frag.Hash[:12])
		live, broken := phoenixCheckFragment(nodes, name, frag, quorumHashes)
		if len(live) == 0 {
			fmt.Fprintf(os.Stderr, "  [СМЕРТЬ] живой сид не найден ни на одном узле — фрагмент %d утерян безвозвратно\n", frag.Index)
			os.Exit(1)
		}
		if len(broken) == 0 {
			fmt.Printf("  все копии живы (%d узлов)\n", len(live))
			continue
		}
		good, _ := fetchWithFallback([]string{live[0]}, fmt.Sprintf("/fragment/%s/%d", name, frag.Index))
		for _, nodeURL := range broken {
			if _, err := putFile(fmt.Sprintf("%s/fragment/%s/%d", nodeURL, name, frag.Index), good); err != nil {
				fmt.Fprintf(os.Stderr, "  [ОТКАЗ] %s не принял фрагмент %d: %v\n", nodeURL, frag.Index, err)
				continue
			}
			check, cerr := fetchWithFallback([]string{nodeURL}, fmt.Sprintf("/fragment/%s/%d", name, frag.Index))
			if cerr != nil {
				fmt.Fprintf(os.Stderr, "  [СРЫВ] %s: фрагмент %d не читается после ремонта: %v\n", nodeURL, frag.Index, cerr)
				continue
			}
			h2 := sha256.Sum256(check)
			if fmt.Sprintf("%x", h2[:]) != frag.Hash || int64(len(check)) != frag.Size {
				fmt.Fprintf(os.Stderr, "  [СРЫВ] %s: фрагмент %d после ремонта всё ещё битый\n", nodeURL, frag.Index)
				continue
			}
			fmt.Printf("  [РЕМОНТ] %s: фрагмент %d восстановлен с %s (перепроверено)\n", nodeURL, frag.Index, live[0])
			repaired++
		}
	}
	fmt.Printf("PHOENIX завершён: %d копий восстановлено\n", repaired)
}
