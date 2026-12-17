package routers

import (
	beego "github.com/beego/beego/v2/server/web"

	"riddlers_gateway_service/controllers"
	"riddlers_gateway_service/proxy"
)

// Init registers the health route and one pair of routes per configured
// proxy prefix ("/v1/wallets" and "/v1/wallets/*"), for every HTTP method.
// Methods and paths are checked again in proxy.Gateway.Prepare.
func Init(routes []proxy.Route) {
	beego.Router("/health", &controllers.HealthController{}, "get:Get")

	// Account (explicit handlers, not a proxy: they combine two services)
	beego.Router("/v1/auth/register", &controllers.AccountController{}, "post:Register")
	beego.Router("/v1/auth/login", &controllers.AccountController{}, "post:Login")
	beego.Router("/v1/auth/logout", &controllers.AccountController{}, "post:Logout")
	beego.Router("/v1/me", &controllers.AccountController{}, "get:Me")
	beego.Router("/v1/customers/lookup", &controllers.AccountController{}, "post:Lookup")
	for _, r := range routes {
		beego.Router(r.Prefix, &controllers.GatewayController{}, "*:Proxy")
		beego.Router(r.Prefix+"/*", &controllers.GatewayController{}, "*:Proxy")
	}
}
