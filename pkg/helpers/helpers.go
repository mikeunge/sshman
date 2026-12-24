package helpers

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const defaultSSHPort = 22

var hostnamePattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)

func SanitizePath(path string) string {
	sPath := path

	usr, _ := user.Current()
	dir := usr.HomeDir

	if path == "~" || path == "$HOME" {
		sPath = dir
	} else if strings.HasPrefix(path, "~/") {
		sPath = filepath.Join(dir, path[2:])
	} else if strings.HasPrefix(path, "$HOME/") {
		sPath = filepath.Join(dir, path[5:])
	}
	return sPath
}

func FileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func ReadFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return []byte{}, fmt.Errorf("cannot read data from file %s, %+v", path, err)
	}
	return data, nil
}

// SplitHostPort parses "host" or "host:port", the port defaults to 22.
func SplitHostPort(s string) (string, uint16, error) {
	if _, err := netip.ParseAddr(s); err == nil {
		return s, defaultSSHPort, nil
	}

	host, port := s, uint64(defaultSSHPort)
	if strings.Contains(s, ":") {
		h, p, err := net.SplitHostPort(s)
		if err != nil {
			return "", 0, fmt.Errorf("'%s' is not a valid host, expected host or host:port", s)
		}
		if port, err = strconv.ParseUint(p, 10, 16); err != nil || port == 0 {
			return "", 0, fmt.Errorf("'%s' is not a valid port", p)
		}
		host = h
	}

	if _, err := netip.ParseAddr(host); err != nil && !hostnamePattern.MatchString(host) {
		return "", 0, fmt.Errorf("'%s' is not a valid hostname or ip address", host)
	}
	return host, uint16(port), nil
}
