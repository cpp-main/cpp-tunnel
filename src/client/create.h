#ifndef CPP_TUNNEL_CLIENT_CREATE_H
#define CPP_TUNNEL_CLIENT_CREATE_H

#include <tbox/main/module.h>

namespace cpp_tunnel {
namespace client {

tbox::main::Module* Create(tbox::main::Context &ctx);

}
}
#endif //CPP_TUNNEL_CLIENT_CREATE_H