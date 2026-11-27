package config

import (
	"os"
	"strings"
)

type Config struct {
	APIAddress       string
	ProxyAddress     string
	DatabasePath     string
	AllowedHosts     []string
	CaptureInterface string
}

func Load() Config {
	apiAddress := os.Getenv("LISTEN_ADDR")
	if apiAddress == "" {
		port := os.Getenv("PORT")
		if port == "" {
			port = "8080"
		}
		apiAddress = "127.0.0.1:" + port
	}

	proxyAddress := os.Getenv("PROXY_ADDR")
	if proxyAddress == "" {
		proxyAddress = "127.0.0.1:8081"
	}

	databasePath := os.Getenv("DB_PATH")
	if databasePath == "" {
		databasePath = "./data/nettrace.db"
	}

	allowedHosts := make([]string, 0)
	for _, host := range strings.Split(os.Getenv("ALLOWED_PROXY_HOSTS"), ",") {
		if host = strings.TrimSpace(host); host != "" {
			allowedHosts = append(allowedHosts, host)
		}
	}

	return Config{
		APIAddress:       apiAddress,
		ProxyAddress:     proxyAddress,
		DatabasePath:     databasePath,
		AllowedHosts:     allowedHosts,
		CaptureInterface: os.Getenv("PACKET_CAPTURE_INTERFACE"),
	}
}
