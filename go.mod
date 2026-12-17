module github.com/M-ultimate/multimate-collector

go 1.22

require (
	github.com/M-ultimate/multimate-contracts/gen/go v0.0.0
	github.com/gosnmp/gosnmp v1.38.0
	google.golang.org/grpc v1.67.1
	google.golang.org/protobuf v1.35.1
)

// Until multimate-contracts publishes tags, CI checks it out next to this repo (see ci.yml).
replace github.com/M-ultimate/multimate-contracts/gen/go => ../multimate-contracts/gen/go
