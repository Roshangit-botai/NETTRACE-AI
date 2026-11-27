package system

import "testing"

func TestParseNeighbors(t *testing.T) {
	output := `Interface: 192.168.1.10 --- 0x7
  Internet Address      Physical Address      Type
  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic
  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic
`

	devices := parseNeighbors(output)
	if len(devices) != 1 {
		t.Fatalf("got %d devices, want 1", len(devices))
	}
	if devices[0].IP != "192.168.1.1" || devices[0].MAC != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("unexpected device: %#v", devices[0])
	}
}

func TestParseConnectionsExcludesListeners(t *testing.T) {
	output := `Proto  Local Address          Foreign Address        State           PID
  TCP    127.0.0.1:8080          0.0.0.0:0              LISTENING       100
  TCP    192.168.1.10:51000      93.184.216.34:443      ESTABLISHED     200
`

	connections := parseConnections(output)
	if len(connections) != 1 {
		t.Fatalf("got %d connections, want 1", len(connections))
	}
	if connections[0].RemoteAddress != "93.184.216.34:443" || connections[0].State != "ESTABLISHED" {
		t.Fatalf("unexpected connection: %#v", connections[0])
	}
}
