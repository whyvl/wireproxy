package wireproxy

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/go-ini/ini"

	"net/netip"
)

type PeerConfig struct {
	PublicKey    string
	PreSharedKey string
	Endpoint     *string
	KeepAlive    int
	AllowedIPs   []netip.Prefix
}

// DeviceConfig contains the information to initiate a wireguard connection
type DeviceConfig struct {
	SecretKey          string
	Endpoint           []netip.Addr
	Peers              []PeerConfig
	DNS                []netip.Addr
	MTU                int
	ListenPort         *int
	CheckAlive         []netip.Addr
	CheckAliveInterval int
}

type UDPProxyTunnelConfig struct {
	BindAddress       string
	Target            string
	InactivityTimeout int
}

type TCPClientTunnelConfig struct {
	BindAddress *net.TCPAddr
	Target      string
}

type STDIOTunnelConfig struct {
	Target string
	Input  *os.File
	Output *os.File
}

type TCPServerTunnelConfig struct {
	ListenPort int
	Target     string
}

type Socks5Config struct {
	BindAddress   string
	Username      string
	Password      string
	TunnelDomains []*regexp.Regexp
	LogDomains    bool
}

type SNIConfig struct {
	BindAddress   string
	TunnelDomains []*regexp.Regexp
	LogDomains    bool
}

type HTTPConfig struct {
	BindAddress   string
	Username      string
	Password      string
	CertFile      string
	KeyFile       string
	TunnelDomains []*regexp.Regexp
	LogDomains    bool
}

type ResolveConfig struct {
	ResolveStrategy string
}

type Configuration struct {
	Device   *DeviceConfig
	Routines []RoutineSpawner
	Resolve  *ResolveConfig
}

func parseString(section *ini.Section, keyName string) (string, error) {
	values, err := parseStrings(section, keyName)
	if err != nil {
		return "", err
	}
	if len(values) == 0 {
		return "", nil
	}
	return values[0], nil
}

func parsePort(section *ini.Section, keyName string) (int, error) {
	key := section.Key(keyName)
	if key == nil {
		return 0, errors.New(keyName + " should not be empty")
	}

	port, err := key.Int()
	if err != nil {
		return 0, err
	}

	if port < 0 || port >= 65536 {
		return 0, errors.New("port should be >= 0 and < 65536")
	}

	return port, nil
}

func parseTCPAddr(section *ini.Section, keyName string) (*net.TCPAddr, error) {
	addrStr, err := parseString(section, keyName)
	if err != nil {
		return nil, err
	}
	return net.ResolveTCPAddr("tcp", addrStr)
}

func parseBase64KeyToHex(section *ini.Section, keyName string) (string, error) {
	key, err := parseString(section, keyName)
	if err != nil {
		return "", err
	}
	result, err := encodeBase64ToHex(key)
	if err != nil {
		return result, err
	}

	return result, nil
}

func encodeBase64ToHex(key string) (string, error) {
	decoded, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return "", errors.New("invalid base64 string: " + key)
	}
	if len(decoded) != 32 {
		return "", errors.New("key should be 32 bytes: " + key)
	}
	return hex.EncodeToString(decoded), nil
}

func parseStrings(section *ini.Section, keyName string) ([]string, error) {
	key := section.Key(strings.ToLower(keyName))
	if key == nil {
		return nil, errors.New(keyName + " should not be empty")
	}

	values := key.ValueWithShadows()
	res := make([]string, 0, len(values))
	for _, value := range values {
		if strings.HasPrefix(value, "$") {
			if strings.HasPrefix(value, "$$") {
				res = append(res, strings.Replace(value, "$$", "$", 1))
				continue
			}
			var ok bool
			value, ok = os.LookupEnv(strings.TrimPrefix(value, "$"))
			if !ok {
				return nil, errors.New(keyName + " references unset environment variable " + key.String())
			}
		}
		res = append(res, value)
	}
	return res, nil
}

func parseNetIP(section *ini.Section, keyName string) ([]netip.Addr, error) {
	values, err := parseStrings(section, keyName)
	if err != nil {
		if strings.Contains(err.Error(), "should not be empty") {
			return []netip.Addr{}, nil
		}
		return nil, err
	}

	ips := make([]netip.Addr, 0)
	for _, value := range values {
		for _, str := range strings.Split(value, ",") {
			str = strings.TrimSpace(str)
			if len(str) == 0 {
				continue
			}
			ip, err := netip.ParseAddr(str)
			if err != nil {
				return nil, err
			}
			ips = append(ips, ip)
		}
	}
	return ips, nil
}

func parseCIDRNetIP(section *ini.Section, keyName string) ([]netip.Addr, error) {
	values, err := parseStrings(section, keyName)
	if err != nil {
		if strings.Contains(err.Error(), "should not be empty") {
			return []netip.Addr{}, nil
		}
		return nil, err
	}

	ips := make([]netip.Addr, 0)
	for _, value := range values {
		for _, str := range strings.Split(value, ",") {
			str = strings.TrimSpace(str)
			if len(str) == 0 {
				continue
			}

			if addr, err := netip.ParseAddr(str); err == nil {
				ips = append(ips, addr)
			} else {
				prefix, err := netip.ParsePrefix(str)
				if err != nil {
					return nil, err
				}

				addr := prefix.Addr()
				ips = append(ips, addr)
			}
		}
	}
	return ips, nil
}

func parseAllowedIPs(section *ini.Section) ([]netip.Prefix, error) {
	values, err := parseStrings(section, "AllowedIPs")
	if err != nil {
		if strings.Contains(err.Error(), "should not be empty") {
			return []netip.Prefix{}, nil
		}
		return nil, err
	}

	ips := make([]netip.Prefix, 0)
	for _, value := range values {
		for _, str := range strings.Split(value, ",") {
			str = strings.TrimSpace(str)
			if len(str) == 0 {
				continue
			}
			prefix, err := netip.ParsePrefix(str)
			if err != nil {
				return nil, err
			}

			ips = append(ips, prefix)
		}
	}
	return ips, nil
}

func resolveIP(ip string) (*net.IPAddr, error) {
	return net.ResolveIPAddr("ip", ip)
}

func resolveIPPAndPort(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", err
	}

	ip, err := resolveIP(host)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(ip.String(), port), nil
}

// ParseInterface parses the [Interface] section and extract the information into `device`
func ParseInterface(cfg *ini.File, device *DeviceConfig) error {
	sections, err := cfg.SectionsByName("Interface")
	if len(sections) != 1 || err != nil {
		return errors.New("one and only one [Interface] is expected")
	}
	section := sections[0]

	address, err := parseCIDRNetIP(section, "Address")
	if err != nil {
		return err
	}

	device.Endpoint = address

	privKey, err := parseBase64KeyToHex(section, "PrivateKey")
	if err != nil {
		return err
	}
	device.SecretKey = privKey

	dns, err := parseNetIP(section, "DNS")
	if err != nil {
		return err
	}
	device.DNS = dns

	if sectionKey, err := section.GetKey("MTU"); err == nil {
		value, err := sectionKey.Int()
		if err != nil {
			return err
		}
		device.MTU = value
	}

	if sectionKey, err := section.GetKey("ListenPort"); err == nil {
		value, err := sectionKey.Int()
		if err != nil {
			return err
		}
		device.ListenPort = &value
	}

	checkAlive, err := parseNetIP(section, "CheckAlive")
	if err != nil {
		return err
	}
	device.CheckAlive = checkAlive

	device.CheckAliveInterval = 5
	if sectionKey, err := section.GetKey("CheckAliveInterval"); err == nil {
		value, err := sectionKey.Int()
		if err != nil {
			return err
		}
		if len(checkAlive) == 0 {
			return errors.New("CheckAliveInterval is only valid when CheckAlive is set")
		}
		if value <= 0 {
			return errors.New("CheckAliveInterval should be greater than zero")
		}

		device.CheckAliveInterval = value
	}

	return nil
}

// ParsePeers parses the [Peer] section and extract the information into `peers`
func ParsePeers(cfg *ini.File, peers *[]PeerConfig) error {
	sections, err := cfg.SectionsByName("Peer")
	if len(sections) < 1 || err != nil {
		return errors.New("at least one [Peer] is expected")
	}

	for _, section := range sections {
		peer := PeerConfig{
			PreSharedKey: "0000000000000000000000000000000000000000000000000000000000000000",
			KeepAlive:    0,
		}

		decoded, err := parseBase64KeyToHex(section, "PublicKey")
		if err != nil {
			return err
		}
		peer.PublicKey = decoded

		if sectionKey, err := section.GetKey("PreSharedKey"); err == nil {
			value, err := encodeBase64ToHex(sectionKey.String())
			if err != nil {
				return err
			}
			peer.PreSharedKey = value
		}

		if sectionKey, err := section.GetKey("Endpoint"); err == nil {
			value := sectionKey.String()
			decoded, err = resolveIPPAndPort(strings.ToLower(value))
			if err != nil {
				return err
			}
			peer.Endpoint = &decoded
		}

		if sectionKey, err := section.GetKey("PersistentKeepalive"); err == nil {
			value, err := sectionKey.Int()
			if err != nil {
				return err
			}
			peer.KeepAlive = value
		}

		peer.AllowedIPs, err = parseAllowedIPs(section)
		if err != nil {
			return err
		}

		*peers = append(*peers, peer)
	}
	return nil
}

func parseTCPClientTunnelConfig(section *ini.Section) (RoutineSpawner, error) {
	config := &TCPClientTunnelConfig{}
	tcpAddr, err := parseTCPAddr(section, "BindAddress")
	if err != nil {
		return nil, err
	}
	config.BindAddress = tcpAddr

	targetSection, err := parseString(section, "Target")
	if err != nil {
		return nil, err
	}
	config.Target = targetSection

	return config, nil
}

func parseSTDIOTunnelConfig(section *ini.Section) (RoutineSpawner, error) {
	config := &STDIOTunnelConfig{}
	targetSection, err := parseString(section, "Target")
	if err != nil {
		return nil, err
	}
	config.Target = targetSection
	config.Input = os.Stdin
	config.Output = os.Stdout

	return config, nil
}

func parseTCPServerTunnelConfig(section *ini.Section) (RoutineSpawner, error) {
	config := &TCPServerTunnelConfig{}

	listenPort, err := parsePort(section, "ListenPort")
	if err != nil {
		return nil, err
	}
	config.ListenPort = listenPort

	target, err := parseString(section, "Target")
	if err != nil {
		return nil, err
	}
	config.Target = target

	return config, nil
}

// parseRegexList reads a whitelist of regular expressions from a section key.
// Each occurrence of the key (one per line; AllowShadows is enabled) is treated
// as a single, complete regex — the value is NOT split on commas, so quantifiers
// like `a{2,4}` work. An absent key yields no patterns. An invalid pattern is a
// configuration error, so --configtest rejects it before any traffic flows.
func parseRegexList(section *ini.Section, keyName string) ([]*regexp.Regexp, error) {
	key, err := section.GetKey(keyName)
	if err != nil {
		return nil, nil
	}

	var patterns []*regexp.Regexp
	for _, raw := range key.ValueWithShadows() {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		re, cerr := regexp.Compile(raw)
		if cerr != nil {
			return nil, errors.New("invalid " + keyName + " regex `" + raw + "`: " + cerr.Error())
		}
		patterns = append(patterns, re)
	}
	return patterns, nil
}

// parseBoolKey reads an optional boolean key, defaulting to false when absent.
func parseBoolKey(section *ini.Section, keyName string) (bool, error) {
	key, err := section.GetKey(keyName)
	if err != nil {
		return false, nil
	}
	return key.Bool()
}

func parseSocks5Config(section *ini.Section) (RoutineSpawner, error) {
	config := &Socks5Config{}

	bindAddress, err := parseString(section, "BindAddress")
	if err != nil {
		return nil, err
	}
	config.BindAddress = bindAddress

	username, _ := parseString(section, "Username")
	config.Username = username

	password, _ := parseString(section, "Password")
	config.Password = password

	tunnelDomains, err := parseRegexList(section, "TunnelDomains")
	if err != nil {
		return nil, err
	}
	config.TunnelDomains = tunnelDomains

	logDomains, err := parseBoolKey(section, "LogDomains")
	if err != nil {
		return nil, err
	}
	config.LogDomains = logDomains

	return config, nil
}

func parseSNIConfig(section *ini.Section) (RoutineSpawner, error) {
	config := &SNIConfig{}

	bindAddress, err := parseString(section, "BindAddress")
	if err != nil {
		return nil, err
	}
	config.BindAddress = bindAddress

	tunnelDomains, err := parseRegexList(section, "TunnelDomains")
	if err != nil {
		return nil, err
	}
	config.TunnelDomains = tunnelDomains

	logDomains, err := parseBoolKey(section, "LogDomains")
	if err != nil {
		return nil, err
	}
	config.LogDomains = logDomains

	return config, nil
}

func parseHTTPConfig(section *ini.Section) (RoutineSpawner, error) {
	config := &HTTPConfig{}

	bindAddress, err := parseString(section, "BindAddress")
	if err != nil {
		return nil, err
	}
	config.BindAddress = bindAddress

	username, _ := parseString(section, "Username")
	config.Username = username

	password, _ := parseString(section, "Password")
	config.Password = password

	certFile, _ := parseString(section, "CertFile")
	config.CertFile = certFile

	keyFile, _ := parseString(section, "KeyFile")
	config.KeyFile = keyFile

	tunnelDomains, err := parseRegexList(section, "TunnelDomains")
	if err != nil {
		return nil, err
	}
	config.TunnelDomains = tunnelDomains

	logDomains, err := parseBoolKey(section, "LogDomains")
	if err != nil {
		return nil, err
	}
	config.LogDomains = logDomains

	return config, nil
}

func parseResolveConfig(section *ini.Section) (*ResolveConfig, error) {
	config := &ResolveConfig{}

	resolvStrategy, _ := parseString(section, "ResolveStrategy")
	config.ResolveStrategy = resolvStrategy

	return config, nil
}

func parseUDPProxyTunnelConfig(section *ini.Section) (RoutineSpawner, error) {
	config := &UDPProxyTunnelConfig{}

	bindAddress, err := parseString(section, "BindAddress")
	if err != nil {
		return nil, err
	}
	config.BindAddress = bindAddress

	target, err := parseString(section, "Target")
	if err != nil {
		return nil, err
	}
	config.Target = target

	inactivityTimeout := 0
	if sectionKey, err := section.GetKey("InactivityTimeout"); err == nil {
		timeoutVal, err := sectionKey.Int()
		if err != nil {
			return nil, err
		}
		if timeoutVal < 0 {
			return nil, errors.New("InactivityTimeout should not be negative")
		}
		inactivityTimeout = timeoutVal
	}
	config.InactivityTimeout = inactivityTimeout

	return config, nil
}

// Takes a function that parses an individual section into a config, and apply it on all
// specified sections
func parseRoutinesConfig(routines *[]RoutineSpawner, cfg *ini.File, sectionName string, f func(*ini.Section) (RoutineSpawner, error)) error {
	sections, err := cfg.SectionsByName(sectionName)
	if err != nil {
		return nil
	}

	for _, section := range sections {
		config, err := f(section)
		if err != nil {
			return err
		}

		*routines = append(*routines, config)
	}

	return nil
}

// ParseConfig takes the path of a configuration file and parses it into Configuration
func ParseConfig(path string) (*Configuration, error) {
	iniOpt := ini.LoadOptions{
		Insensitive:            true,
		AllowShadows:           true,
		AllowNonUniqueSections: true,
	}

	cfg, err := ini.LoadSources(iniOpt, path)
	if err != nil {
		return nil, err
	}

	device := &DeviceConfig{
		MTU: 1420,
	}

	resolve := &ResolveConfig{
		ResolveStrategy: "auto",
	}

	root := cfg.Section("")
	wgConf, err := root.GetKey("WGConfig")
	wgCfg := cfg
	if err == nil {
		wgPath := wgConf.String()
		// A bare filename (no path separators) is resolved relative to the
		// directory of the parent config file, so the wg config can sit
		// alongside the wireproxy config without needing a full path.
		if filepath.Base(wgPath) == wgPath {
			wgPath = filepath.Join(filepath.Dir(path), wgPath)
		}
		wgCfg, err = ini.LoadSources(iniOpt, wgPath)
		if err != nil {
			return nil, err
		}
	}

	err = ParseInterface(wgCfg, device)
	if err != nil {
		return nil, err
	}

	err = ParsePeers(wgCfg, &device.Peers)
	if err != nil {
		return nil, err
	}

	var routinesSpawners []RoutineSpawner

	err = parseRoutinesConfig(&routinesSpawners, cfg, "TCPClientTunnel", parseTCPClientTunnelConfig)
	if err != nil {
		return nil, err
	}

	err = parseRoutinesConfig(&routinesSpawners, cfg, "STDIOTunnel", parseSTDIOTunnelConfig)
	if err != nil {
		return nil, err
	}

	err = parseRoutinesConfig(&routinesSpawners, cfg, "TCPServerTunnel", parseTCPServerTunnelConfig)
	if err != nil {
		return nil, err
	}

	err = parseRoutinesConfig(&routinesSpawners, cfg, "Socks5", parseSocks5Config)
	if err != nil {
		return nil, err
	}

	err = parseRoutinesConfig(&routinesSpawners, cfg, "http", parseHTTPConfig)
	if err != nil {
		return nil, err
	}

	err = parseRoutinesConfig(&routinesSpawners, cfg, "SNI", parseSNIConfig)
	if err != nil {
		return nil, err
	}

	if resolveSection, err := cfg.GetSection("Resolve"); err == nil {
		resolve, err = parseResolveConfig(resolveSection)
		if err != nil {
			return nil, err
		}
	}

	err = parseRoutinesConfig(&routinesSpawners, cfg, "UDPProxyTunnel", parseUDPProxyTunnelConfig)
	if err != nil {
		return nil, err
	}

	return &Configuration{
		Device:   device,
		Routines: routinesSpawners,
		Resolve:  resolve,
	}, nil
}
