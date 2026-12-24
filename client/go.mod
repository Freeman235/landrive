module landrive/client

go 1.20

require (
	github.com/billziss-gh/cgofuse v1.5.0
	github.com/gorilla/websocket v1.5.1
	github.com/hashicorp/yamux v0.1.1
	github.com/hirochachacha/go-smb2 v1.1.0
	github.com/jchv/go-webview2 v0.0.0-20260205173254-56598839c808
	github.com/pkg/sftp v1.13.6
	golang.org/x/crypto v0.18.0
	golang.org/x/sys v0.18.0
	gopkg.in/yaml.v3 v3.0.1
	landrive/shared v0.0.0
)

require (
	github.com/geoffgarside/ber v1.1.0 // indirect
	github.com/jchv/go-winloader v0.0.0-20250406163304-c1995be93bd1 // indirect
	github.com/kr/fs v0.1.0 // indirect
	golang.org/x/net v0.17.0 // indirect
)

replace landrive/shared => ../shared
