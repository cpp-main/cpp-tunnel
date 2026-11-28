#include <tbox/main/main.h>

#include "client/create.h"

namespace tbox {
namespace main {

void RegisterApps(Module &app, Context &ctx)
{
    app.add(cpp_tunnel::client::Create(ctx));
}

std::string GetAppDescribe()
{
    return "cpp-tunnel client: encrypted tunnel to cpp-tunnel-server.";
}

std::string GetAppBuildTime()
{
    return __DATE__ " " __TIME__;
}

void GetAppVersion(int &major, int &minor, int &rev, int &build)
{
    major = 0;
    minor = 9;
    rev = 0;
    build = 0;
}

}
}