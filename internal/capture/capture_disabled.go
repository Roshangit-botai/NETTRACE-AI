//go:build !pcap

package capture

func availableInterfaces() ([]Interface, error) {
	return nil, captureDisabledError("")
}

func resolveCaptureInterface(interfaceName string) (string, error) {
	return "", captureDisabledError(interfaceName)
}

func openCapture(interfaceName string, _ *Monitor) (func(), func(), error) {
	return nil, nil, captureDisabledError(interfaceName)
}
