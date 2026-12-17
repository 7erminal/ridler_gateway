package main

import (
	"fmt"
	"os"
	"strings"
	"time"

	beego "github.com/beego/beego/v2/server/web"

	"riddlers_gateway_service/controllers"
	"riddlers_gateway_service/middleware"
	"riddlers_gateway_service/observability"
	"riddlers_gateway_service/proxy"
	"riddlers_gateway_service/routers"
)

func main() {
	// LOG_LEVEL env var wins over conf "loglevel"; default info.
	level := os.Getenv("LOG_LEVEL")
	if level == "" {
		level = beego.AppConfig.DefaultString("loglevel", "info")
	}
	observability.Setup("gateway", level, os.Stdout)

	cfg, err := loadConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, "gateway: bad configuration:", err)
		os.Exit(1)
	}
	g, err := proxy.New(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "gateway: bad configuration:", err)
		os.Exit(1)
	}
	controllers.SetGateway(g)

	middleware.Register()
	routers.Init(g.Routes())

	beego.RunWithMiddleWares("", middleware.AccessLog)
}

// loadConfig reads upstream settings. Environment variables override
// conf/app.conf (WALLET_SERVICE_URL, AUTH_SERVICE_URL) so deployments need no
// file edits.
func loadConfig() (proxy.Config, error) {
	str := func(env, key, def string) string {
		if v := os.Getenv(env); v != "" {
			return v
		}
		return beego.AppConfig.DefaultString(key, def)
	}
	dur := func(key string, def time.Duration) time.Duration {
		s := beego.AppConfig.DefaultString(key, "")
		if s == "" {
			return def
		}
		if strings.TrimSpace(s) == "0" && key == "authcachettl" {
			return 0
		}
		d, err := time.ParseDuration(strings.TrimSpace(s))
		if err != nil || d <= 0 {
			return def
		}
		return d
	}
	return proxy.Config{
		Upstreams: []proxy.Upstream{{
			Name:    "wallet",
			BaseURL: str("WALLET_SERVICE_URL", "walletserviceurl", "http://127.0.0.1:8081"),
			Timeout: dur("wallettimeout", 15*time.Second),
		}},
		Routes: []proxy.Route{
			{Prefix: "/v1/wallets", Upstream: "wallet", Authenticated: true},
			{Prefix: "/v1/invitations", Upstream: "wallet", Authenticated: true},
			{Prefix: "/v1/funding-sources", Upstream: "wallet", Authenticated: true},
		},
		AuthURL:         str("AUTH_SERVICE_URL", "authserviceurl", "http://localhost:5080"),
		AuthTimeout:     dur("authtimeout", 5*time.Second),
		CustomerURL:     str("CUSTOMER_SERVICE_URL", "customerserviceurl", "http://localhost:5083"),
		CustomerTimeout: dur("customertimeout", 10*time.Second),
		Account: proxy.AccountConfig{
			SignupCategory:      str("SIGNUP_CUSTOMER_CATEGORY", "signupcategory", "1"),
			SignupBranch:        str("SIGNUP_BRANCH", "signupbranch", "1"),
			SignupAddedBy:       str("SIGNUP_ADDED_BY", "signupaddedby", "1"),
			SignupDob:           str("SIGNUP_DEFAULT_DOB", "signupdob", "2000-01-01"),
			MaxFailuresPerPhone: beego.AppConfig.DefaultInt("loginmaxfailuresperphone", 5),
			MaxFailuresPerIP:    beego.AppConfig.DefaultInt("loginmaxfailuresperip", 20),
			LoginWindow:         dur("loginwindow", 15*time.Minute),
		},
		AuthCacheTTL:     dur("authcachettl", 30*time.Second),
		AuthCacheMax:     beego.AppConfig.DefaultInt("authcachemax", 10000),
		MaxRequestBytes:  int64(beego.AppConfig.DefaultInt("maxrequestbytes", 128<<10)),
		MaxResponseBytes: int64(beego.AppConfig.DefaultInt("maxresponsebytes", 4<<20)),
	}, nil
}
