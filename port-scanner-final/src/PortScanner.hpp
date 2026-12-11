#pragma once

#include <boost/asio.hpp>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <string>
#include <vector>

class PortScanner {
public:
    PortScanner(boost::asio::ip::address address,
                std::string host,
                std::vector<std::uint16_t> ports,
                std::size_t concurrency,
                unsigned timeout_ms,
                bool verbose);

    void run();

private:
    using tcp = boost::asio::ip::tcp;
    using Strand = boost::asio::strand<boost::asio::io_context::executor_type>;

    struct Session;

    void scheduleNext();
    void scanPort(std::uint16_t port);
    void portFinished();

    boost::asio::io_context io_;
    Strand strand_;
    boost::asio::ip::address address_;
    std::string host_;
    std::deque<std::uint16_t> pending_ports_;
    std::size_t concurrency_;
    std::size_t active_ = 0;
    unsigned timeout_ms_;
    bool verbose_;
};
