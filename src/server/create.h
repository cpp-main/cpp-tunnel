#ifndef CPP_TUNNEL_SERVER_CREATE_H
#define CPP_TUNNEL_SERVER_CREATE_H

#include <tbox/main/module.h>

namespace cpp_tunnel {
namespace server {

tbox::main::Module* Create(tbox::main::Context &ctx);

}
}
#endif //CPP_TUNNEL_SERVER_CREATE_H