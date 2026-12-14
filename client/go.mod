module landrive/client

go 1.20

require (
	github.com/billziss-gh/cgofuse v1.5.0
	github.com/getlantern/systray v1.2.2
	github.com/hashicorp/yamux v0.1.1
	golang.org/x/sys v0.18.0
	gopkg.in/yaml.v3 v3.0.1
	landrive/shared v0.0.0
)

replace landrive/shared => ../shared
