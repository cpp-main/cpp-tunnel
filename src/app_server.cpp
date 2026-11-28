#include <tbox/main/main.h>

#include "server/create.h"

namespace tbox {
namespace main {

void RegisterApps(Module &app, Context &ctx)
{
    app.add(cpp_tunnel::server::Create(ctx));
}

std::string GetAppDescribe()
{
    return "cpp-tunnel server: encrypted tunnel for cpp-socks5.";
}

std::string GetAppBuildTime()
{
    return __DATE__ " " __TIME__;
}

void GetAppVersion(int &major, int &minor, int &rev, int &build)
{
    major = 0;
    minor = 8;
    rev = 0;
    build = 0;
}

}
}