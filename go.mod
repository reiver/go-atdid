module github.com/reiver/go-atdid

go 1.25.1

require (
	codeberg.org/reiver/go-erorr v0.0.0-20260509033006-5ff6fb3009f8
	codeberg.org/reiver/go-field v0.0.0-20260509032856-5b4f754dc77e
	github.com/reiver/go-did v0.0.0-20261124200036-550f9c350c34
	github.com/reiver/go-didkey v0.0.0-20261124182344-f15cc0632a68
	github.com/reiver/go-didplc v0.0.0-20261209195703-514c567ca528
	github.com/reiver/go-didweb v0.0.0-20261209202413-6dad994bcad0
)

require (
	github.com/reiver/go-calltrace v0.0.0-20251216205616-3931a8c7b154 // indirect
	github.com/reiver/go-erorr v0.0.0-20240801233437-8cbde6d1fa3f // indirect
	github.com/reiver/go-rfc2234 v0.0.0-20240824134608-874192441e79 // indirect
	github.com/reiver/go-rfc3986 v0.0.0-20250830184806-d40467d93255 // indirect
	github.com/reiver/go-utf8 v2.0.2-0.20240825112455-f6c2bd439d4f+incompatible // indirect
	golang.org/x/exp v0.0.0-20251125195548-87e1e737ad39 // indirect
	golang.org/x/net v0.46.0 // indirect
	golang.org/x/text v0.30.0 // indirect
)

replace github.com/reiver/go-didweb => ../go-didweb

replace github.com/reiver/go-didplc => ../go-didplc
