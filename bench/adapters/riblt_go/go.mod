module ocelot.local/bench/riblt_go

go 1.24

require (
	github.com/dchest/siphash v1.2.3
	github.com/yangl1996/riblt v0.1.2
)

replace github.com/yangl1996/riblt => /tmp/ocelot_competitors/vendor/riblt_go
