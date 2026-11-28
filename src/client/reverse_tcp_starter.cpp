#include "reverse_tcp_starter.h"

#include <chrono>

#include <tbox/base/defines.h>
#include <tbox/base/log.h>
#include <tbox/network/sockaddr.h>

namespace cpp_tunnel {
namespace client {

using namespace std::placeholders;
using namespace tbox;

ReverseTcpStarter::ReverseTcpStarter(main::Context &ctx, dns::Dns &dns,
                                     const std::string &host, uint16_t port,
                                     int timeout_seconds,
                                     ConnectedCallback on_connected,
                                     FailedCallback on_failed)
  : ctx_(ctx)
  , dns_(dns)
  , host_(host)
  , port_(port)
  , on_connected_(std::move(on_connected))
  , on_failed_(std::move(on_failed))
  , timeout_timer_(ctx.loop()->newTimerEvent())
{
    timeout_timer_->initialize(std::chrono::seconds(timeout_seconds > 0 ? timeout_seconds : 10), event::Event::Mode::kOneshot);
    timeout_timer_->setCallback(std::bind(&ReverseTcpStarter::onTimeout, this));
}

ReverseTcpStarter::~ReverseTcpStarter()
{
    CHECK_DELETE_RESET_OBJ(connector_);
    CHECK_DELETE_RESET_OBJ(timeout_timer_);
}

void ReverseTcpStarter::start()
{
    timeout_timer_->enable();

    network::IPAddress ip;
    if (network::IPAddress::FromString(host_, ip)) {
        ips_.assign(1, ip);
        ip_index_ = 0;
        startConnect(ips_[0]);
        return;
    }

    dns_token_ = dns_.query(host_, std::bind(&ReverseTcpStarter::onDnsResult, this, _1, _2));
    if (!dns_token_) {
        LogNotice("reverse tcp resolve local target fail: %s", host_.c_str());
        stop();
        if (on_failed_)
            on_failed_();
    }
}

void ReverseTcpStarter::stop()
{
    if (finished_)
        return;
    finished_ = true;
    timeout_timer_->disable();
    if (dns_token_) {
        dns_.cancel(dns_token_);
        dns_token_.reset();
    }
    resetConnector();
}

void ReverseTcpStarter::resetConnector()
{
    if (connector_ != nullptr) {
        auto *tobe_delete = connector_;
        connector_ = nullptr;
        ctx_.loop()->runNext([tobe_delete] { delete tobe_delete; });
    }
}

void ReverseTcpStarter::onDnsResult(const dns::Result &result, dns::Dns::Source source)
{
    (void)source;
    if (finished_)
        return;
    dns_token_.reset();
    timeout_timer_->disable();

    if (result.status != dns::Result::Status::kSuccess || result.a_vec.empty()) {
        stop();
        if (on_failed_)
            on_failed_();
        return;
    }

    ips_.clear();
    for (const auto &a : result.a_vec)
        ips_.push_back(a.ip);
    ip_index_ = 0;
    startConnect(ips_[0]);
}

void ReverseTcpStarter::startConnect(const network::IPAddress &ip)
{
    if (finished_)
        return;

    connector_ = new network::TcpRawConnector(ctx_.loop());
    connector_->initialize(network::SockAddr(ip, port_));
    connector_->setConnectedCallback(std::bind(&ReverseTcpStarter::onConnected, this, _1));
    connector_->setConnectFailCallback(std::bind(&ReverseTcpStarter::onConnectFail, this));
    connector_->setTryTimes(1);
    timeout_timer_->enable();

    if (!connector_->start()) {
        onConnectFail();
    }
}

void ReverseTcpStarter::onConnected(network::TcpConnection *conn)
{
    if (finished_)
        return;
    finished_ = true;
    timeout_timer_->disable();
    resetConnector();
    if (on_connected_)
        on_connected_(conn);
}

void ReverseTcpStarter::onConnectFail()
{
    if (finished_)
        return;
    timeout_timer_->disable();
    resetConnector();

    ++ip_index_;
    if (ip_index_ < ips_.size()) {
        startConnect(ips_[ip_index_]);
        return;
    }

    stop();
    if (on_failed_)
        on_failed_();
}

void ReverseTcpStarter::onTimeout()
{
    if (finished_)
        return;
    onConnectFail();
}

}
}
