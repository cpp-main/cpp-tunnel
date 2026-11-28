#include "create.h"

#include "module.h"

namespace cpp_tunnel {
namespace client {

tbox::main::Module* Create(tbox::main::Context &ctx)
{
    return new Module(ctx);
}

}
}