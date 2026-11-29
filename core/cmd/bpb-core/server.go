package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"bpb/core/xray"
)

// controlProtocol is the version the app checks in the handshake, so an old
// bpb-core.exe left next to a newer app is refused instead of misbehaving.
const controlProtocol = 1

type request struct {
	ID     int64           `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

type response struct {
	ID     int64   `json:"id"`
	Result any     `json:"result,omitempty"`
	Error  *string `json:"error,omitempty"`
}

type trafficTotals struct {
	rateUp, rateDown   int64
	totalUp, totalDown int64
}

type server struct {
	addr    string
	token   string
	dataDir string

	conn    net.Conn
	writeMu sync.Mutex

	// coreMu serializes start / stop / configureSSH, which must not interleave.
	coreMu  sync.Mutex
	ctrl    *xray.Controller
	scanner *xray.ScannerBridge

	mu          sync.Mutex
	state       string
	lastErr     *string
	detail      *string
	connectedAt int64
	traffic     trafficTotals
	samplerStop chan struct{}
	scanStop    chan struct{}
}

func newServer(addr, token, dataDir string) *server {
	return &server{
		addr:    addr,
		token:   token,
		dataDir: dataDir,
		ctrl:    xray.NewController(),
		scanner: xray.NewScannerBridge(),
		state:   "disconnected",
	}
}

// serve dials the app's control server, authenticates, then serves requests until
// the connection closes (the app quit, or shutdown).
func (s *server) serve() error {
	conn, err := dialBack(s.addr)
	if err != nil {
		return err
	}
	s.conn = conn
	defer conn.Close()

	if err := s.send(map[string]any{
		"event":    "hello",
		"token":    s.token,
		"protocol": controlProtocol,
		"version":  xray.Version(),
	}); err != nil {
		return err
	}

	sc := bufio.NewScanner(conn)
	// Xray configs can be large; the default 64 KiB line is not enough.
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var req request
		if err := json.Unmarshal(line, &req); err != nil {
			continue
		}
		go s.handle(req)
	}
	return sc.Err()
}

func dialBack(addr string) (net.Conn, error) {
	var lastErr error
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		time.Sleep(200 * time.Millisecond)
	}
	return nil, fmt.Errorf("dial control server %s: %w", addr, lastErr)
}

func (s *server) send(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.conn == nil {
		return net.ErrClosed
	}
	_, err = s.conn.Write(b)
	return err
}

func (s *server) close() {
	s.mu.Lock()
	conn := s.conn
	s.mu.Unlock()
	if conn != nil {
		conn.Close()
	}
}

func (s *server) handle(req request) {
	result, err := s.dispatch(req.Method, req.Params)
	resp := response{ID: req.ID}
	if err != nil {
		msg := err.Error()
		resp.Error = &msg
	} else {
		resp.Result = result
	}
	// Reply before tearing the connection down, so a client awaiting shutdown
	// sees its response rather than a reset.
	s.send(resp)
	if req.Method == "shutdown" {
		s.stop()
		s.close()
	}
}

func (s *server) dispatch(method string, params json.RawMessage) (any, error) {
	switch method {
	case "start":
		var p startParams
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return nil, s.start(p)
	case "stop":
		return nil, s.stop()
	case "shutdown":
		return nil, nil
	case "state":
		return s.stateSnapshot(), nil
	case "listProcesses":
		list, err := listProcesses()
		if err != nil {
			return nil, err
		}
		if list == nil {
			list = []processInfo{}
		}
		return list, nil
	case "traffic":
		return s.trafficSnapshot(), nil
	case "measureDelay":
		var p struct {
			URL string `json:"url"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return s.ctrl.MeasureDelay(p.URL)
	case "getMyIp":
		var p struct {
			URL string `json:"url"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		ip, err := s.ctrl.GetMyIp(p.URL)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"ip":                ip.IP,
			"country_code":      ip.CountryCode,
			"organization_name": ip.ISP,
		}, nil
	case "sshHostKey":
		return s.ctrl.SSHHostKey(), nil
	case "readLog":
		var p struct {
			Log string `json:"log"`
		}
		_ = json.Unmarshal(params, &p)
		return s.readLog(p.Log)
	case "logSizes":
		return s.logSizes(), nil
	case "clearLog":
		return nil, s.clearLogs()
	case "versions":
		return map[string]string{"xray": xray.Version(), "psiphon": "", "tor": ""}, nil
	case "checkDns":
		var p struct {
			Request string `json:"request"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return json.RawMessage(xray.CheckDNSJSON(p.Request)), nil
	case "geoIPCidrs":
		var p struct {
			Code string `json:"code"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return xray.GeoIPCIDRs(p.Code)
	case "startEchGateway":
		if msg := xray.StartEchGateway(); msg != "" {
			return nil, errors.New(msg)
		}
		return nil, nil
	case "saveGeoAssets":
		var p struct {
			Files map[string]geoAsset `json:"files"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return nil, s.saveGeoAssets(p.Files)
	case "scanStart":
		var p struct {
			Config string `json:"config"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if msg := s.scanner.StartScan(p.Config); msg != "" {
			return nil, errors.New(msg)
		}
		s.startScanEvents()
		return nil, nil
	case "scanPause":
		return nil, scanControl(s.scanner.PauseScan())
	case "scanResume":
		return nil, scanControl(s.scanner.ResumeScan())
	case "scanStop":
		err := scanControl(s.scanner.StopScan())
		s.stopScanEvents()
		s.scanner.CloseScan()
		return nil, err
	default:
		return nil, fmt.Errorf("unknown method %q", method)
	}
}

func scanControl(msg string) error {
	if msg != "" {
		return errors.New(msg)
	}
	return nil
}

// --- start / stop ---

type startParams struct {
	Config           string   `json:"config"`
	Remark           string   `json:"remark"`
	MTU              int      `json:"mtu"`
	ProxyOnly        bool     `json:"proxyOnly"`
	PerAppMode       string   `json:"perAppMode"`
	Apps             []string `json:"apps"`
	SSHConfig        string   `json:"sshConfig"`
	BrowserDialer    bool     `json:"browserDialer"`
	VerifyConnection bool     `json:"verifyConnection"`
}

func (s *server) start(p startParams) error {
	if p.Config == "" {
		return errors.New("config is required")
	}
	s.coreMu.Lock()
	defer s.coreMu.Unlock()

	if s.ctrl.IsRunning() {
		s.stopSampler()
		_ = s.ctrl.Stop()
	}
	s.setState("connecting", nil)

	if msg := s.ctrl.ConfigureSSH(p.SSHConfig); msg != "" {
		s.setState("disconnected", &msg)
		return errors.New(msg)
	}
	if p.BrowserDialer {
		// The Browser Dialer opens Xray's WebSockets from a WebView, which this port
		// has no equivalent of; the normal TLS handshake is used instead.
		msg := "Browser Dialer is not available on Windows yet; use Normal or Fragment."
		s.setState("disconnected", &msg)
		return errors.New(msg)
	}

	if p.PerAppMode == "include" && len(p.Apps) > 0 {
		msg := "Per-app include mode is not available on Windows yet; use Exclude."
		s.setState("disconnected", &msg)
		return errors.New(msg)
	}

	config, err := s.prepareConfig(p.Config)
	if err != nil {
		msg := err.Error()
		s.setState("disconnected", &msg)
		return err
	}

	config, err = applyPerApp(config, p.PerAppMode, p.Apps)
	if err != nil {
		msg := err.Error()
		s.setState("disconnected", &msg)
		return err
	}

	s.mu.Lock()
	s.traffic = trafficTotals{}
	s.mu.Unlock()

	if err := s.ctrl.Start(config, 0); err != nil {
		msg := err.Error()
		s.setState("disconnected", &msg)
		return err
	}

	s.setState("connected", nil)
	s.startSampler()
	return nil
}

func (s *server) stop() error {
	s.coreMu.Lock()
	defer s.coreMu.Unlock()
	if !s.ctrl.IsRunning() {
		s.stopSampler()
		s.setState("disconnected", nil)
		return nil
	}
	s.setState("disconnecting", nil)
	s.stopSampler()
	err := s.ctrl.Stop()
	s.setState("disconnected", nil)
	return err
}

// prepareConfig points Xray's log at the app's log file, so readLog and the log
// page work, and returns the JSON to hand to the core.
func (s *server) prepareConfig(raw string) (string, error) {
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return "", fmt.Errorf("config error: %w", err)
	}
	logFile := s.logPath("xray")
	lg, _ := m["log"].(map[string]any)
	if lg == nil {
		lg = map[string]any{}
	}
	if v, _ := lg["access"].(string); v == "" {
		lg["access"] = logFile
	}
	if v, _ := lg["error"].(string); v == "" {
		lg["error"] = logFile
	}
	m["log"] = lg
	b, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// --- state ---

func (s *server) setState(state string, errMsg *string) {
	s.mu.Lock()
	s.state = state
	s.lastErr = errMsg
	if state == "connected" && s.connectedAt == 0 {
		s.connectedAt = time.Now().UnixMilli()
	}
	if state == "disconnected" {
		s.connectedAt = 0
	}
	at := s.connectedAt
	detail := s.detail
	s.mu.Unlock()
	s.send(map[string]any{
		"event":       "state",
		"state":       state,
		"error":       errMsg,
		"connectedAt": at,
		"detail":      detail,
	})
}

func (s *server) stateSnapshot() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return map[string]any{
		"state":       s.state,
		"error":       s.lastErr,
		"connectedAt": s.connectedAt,
		"detail":      s.detail,
	}
}

// --- traffic ---

func (s *server) startSampler() {
	s.stopSampler()
	stop := make(chan struct{})
	s.mu.Lock()
	s.samplerStop = stop
	s.mu.Unlock()
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				s.sampleTraffic()
			}
		}
	}()
}

func (s *server) stopSampler() {
	s.mu.Lock()
	stop := s.samplerStop
	s.samplerStop = nil
	s.mu.Unlock()
	if stop != nil {
		close(stop)
	}
}

// sampleTraffic reads Xray's outbound counters, which reset on each read, so the
// difference is the traffic of the last second.
func (s *server) sampleTraffic() {
	raw := s.ctrl.OutboundTraffic()
	var up, down int64
	for _, rec := range strings.Split(strings.TrimSuffix(raw, ";"), ";") {
		parts := strings.Split(rec, ",")
		if len(parts) != 3 {
			continue
		}
		n, err := strconv.ParseInt(parts[2], 10, 64)
		if err != nil {
			continue
		}
		switch parts[1] {
		case "uplink":
			up += n
		case "downlink":
			down += n
		}
	}
	s.mu.Lock()
	s.traffic.rateUp = up
	s.traffic.rateDown = down
	s.traffic.totalUp += up
	s.traffic.totalDown += down
	s.mu.Unlock()
}

func (s *server) trafficSnapshot() map[string]int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return map[string]int64{
		"proxyUp":        s.traffic.rateUp,
		"proxyDown":      s.traffic.rateDown,
		"directUp":       0,
		"directDown":     0,
		"proxyUpTotal":   s.traffic.totalUp,
		"proxyDownTotal": s.traffic.totalDown,
	}
}

// --- scanner events ---

func (s *server) startScanEvents() {
	s.stopScanEvents()
	stop := make(chan struct{})
	s.mu.Lock()
	s.scanStop = stop
	s.mu.Unlock()
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			ev := s.scanner.PollEvent(500)
			if ev == "" {
				if !s.scanner.IsRunning() {
					return
				}
				time.Sleep(50 * time.Millisecond)
				continue
			}
			s.send(map[string]any{"event": "scan", "data": json.RawMessage(ev)})
		}
	}()
}

func (s *server) stopScanEvents() {
	s.mu.Lock()
	stop := s.scanStop
	s.scanStop = nil
	s.mu.Unlock()
	if stop != nil {
		close(stop)
	}
}

// --- files ---

func (s *server) logPath(name string) string {
	switch name {
	case "tor":
		return filepath.Join(s.dataDir, "logs", "tor.log")
	case "psiphon":
		return filepath.Join(s.dataDir, "logs", "psiphon.log")
	default:
		return filepath.Join(s.dataDir, "logs", "xray.log")
	}
}

func (s *server) readLog(name string) (string, error) {
	f, err := os.Open(s.logPath(name))
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	const maxTail = 256 * 1024
	offset := int64(0)
	if st.Size() > maxTail {
		offset = st.Size() - maxTail
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return "", err
	}
	b, err := io.ReadAll(f)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (s *server) logSizes() map[string]int64 {
	sizes := map[string]int64{}
	for _, name := range []string{"xray", "tor", "psiphon"} {
		if st, err := os.Stat(s.logPath(name)); err == nil {
			sizes[name] = st.Size()
		}
	}
	return sizes
}

func (s *server) clearLogs() error {
	for _, name := range []string{"xray", "tor", "psiphon"} {
		if err := os.Truncate(s.logPath(name), 0); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

type geoAsset struct {
	Data   string `json:"data"`
	Sha256 string `json:"sha256"`
}

// saveGeoAssets replaces Xray's routing files, checking each against its SHA-256
// first: none is replaced unless all match.
func (s *server) saveGeoAssets(files map[string]geoAsset) error {
	if len(files) == 0 {
		return errors.New("no files")
	}
	decoded := make(map[string][]byte, len(files))
	for name, f := range files {
		data, err := base64.StdEncoding.DecodeString(f.Data)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		sum := sha256.Sum256(data)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), f.Sha256) {
			return fmt.Errorf("%s: SHA-256 mismatch", name)
		}
		decoded[name] = data
	}
	for name, data := range decoded {
		tmp := filepath.Join(s.dataDir, name+".tmp")
		if err := os.WriteFile(tmp, data, 0o644); err != nil {
			return err
		}
		if err := os.Rename(tmp, filepath.Join(s.dataDir, name)); err != nil {
			return err
		}
	}
	return nil
}

func (s *server) stopCore() {
	s.stopScanEvents()
	s.stopSampler()
	s.coreMu.Lock()
	_ = s.ctrl.Stop()
	s.coreMu.Unlock()
	s.setState("disconnected", nil)
}
