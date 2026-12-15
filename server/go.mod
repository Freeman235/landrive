module landrive/server

go 1.22

require (
	github.com/gorilla/websocket v1.5.3
	github.com/hashicorp/yamux v0.1.1
	github.com/jackc/pgx/v5 v5.6.0
	golang.org/x/crypto v0.24.0
	golang.org/x/sys v0.21.0
	gopkg.in/yaml.v3 v3.0.1
	landrive/shared v0.0.0
)

replace landrive/shared => ../shared
