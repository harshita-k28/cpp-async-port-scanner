#include "PortScanner.hpp"

#include <algorithm>
#include <array>
#include <iostream>
#include <memory>
#include <mutex>
#include <thread>

using boost::asio::bind_executor;
using boost::asio::steady_timer;
using boost::asio::ip::tcp;
using boost::system::error_code;

namespace {
std::string serviceName(std::uint16_t port) {
    switch (port) {
        case 20: return "FTP-data";
        case 21: return "FTP";
        case 22: return "SSH";
        case 23: return "Telnet";
        case 25: return "SMTP";
        case 53: return "DNS";
        case 80: return "HTTP";
        case 110: return "POP3";
        case 143: return "IMAP";
        case 443: return "HTTPS";
        case 445: return "SMB";
        case 3306: return "MySQL";
        case 3389: return "RDP";
        case 5432: return "PostgreSQL";
        case 8080: return "HTTP-alt";
        default: return "unknown";
    }
}

std::string cleanBanner(const char* data, std::size_t size) {
    std::string result;
    for (std::size_t i = 0; i < size && result.size() < 160; ++i) {
        const unsigned char c = static_cast<unsigned char>(data[i]);
        if (c == '\r' || c == '\n' || c == '\t') result += ' ';
        else if (c >= 32 && c <= 126) result += static_cast<char>(c);
    }
    return result;
}
}

struct PortScanner::Session : std::enable_shared_from_this<Session> {
    enum class Stage { connecting, reading, finished };

    PortScanner& scanner;
    std::uint16_t port;
    tcp::socket socket;
    steady_timer timer;
    Stage stage = Stage::connecting;
    std::array<char, 512> buffer{};

    Session(PortScanner& owner, std::uint16_t target_port)
        : scanner(owner), port(target_port), socket(owner.io_), timer(owner.io_) {}

    void start() {
        auto self = shared_from_this();
        timer.expires_after(std::chrono::milliseconds(scanner.timeout_ms_));
        timer.async_wait(bind_executor(scanner.strand_,
            [self](const error_code& ec) {
                if (ec || self->stage != Stage::connecting) return;

                self->stage = Stage::finished;
                error_code ignored;
                self->socket.close(ignored);
                std::cout << self->port << "/tcp  FILTERED  (connection timed out)\n";
                self->scanner.portFinished();
            }));

        socket.async_connect(tcp::endpoint(scanner.address_, port),
            bind_executor(scanner.strand_,
                [self](const error_code& ec) {
                    if (self->stage != Stage::connecting) return;

                    error_code ignored;
                    self->timer.cancel();

                    if (ec) {
                        self->stage = Stage::finished;
                        const char* status =
                            (ec == boost::asio::error::connection_refused)
                                ? "CLOSED" : "FILTERED";
                        std::cout << self->port << "/tcp  " << status
                                  << "  (" << ec.message() << ")\n";
                        self->socket.close(ignored);
                        self->scanner.portFinished();
                        return;
                    }

                    self->stage = Stage::reading;
                    std::cout << self->port << "/tcp  OPEN      "
                              << serviceName(self->port) << '\n';

                    // A separate read timeout prevents banner grabbing from hanging.
                    self->timer.expires_after(
                        std::chrono::milliseconds(self->scanner.timeout_ms_));
                    self->timer.async_wait(bind_executor(self->scanner.strand_,
                        [self](const error_code& timer_ec) {
                            if (timer_ec || self->stage != Stage::reading) return;
                            self->stage = Stage::finished;
                            error_code ignored_close;
                            self->socket.close(ignored_close);
                            self->scanner.portFinished();
                        }));

                    self->socket.async_read_some(boost::asio::buffer(self->buffer),
                        bind_executor(self->scanner.strand_,
                            [self](const error_code& read_ec, std::size_t bytes) {
                                if (self->stage != Stage::reading) return;

                                error_code ignored_cancel;
                                self->timer.cancel();

                                if (!read_ec && bytes > 0 && self->scanner.verbose_) {
                                    const auto banner = cleanBanner(self->buffer.data(), bytes);
                                    if (!banner.empty())
                                        std::cout << "    banner: " << banner << '\n';
                                }

                                self->stage = Stage::finished;
                                error_code ignored_close;
                                self->socket.close(ignored_close);
                                self->scanner.portFinished();
                            }));
                }));
    }
};

PortScanner::PortScanner(boost::asio::ip::address address,
                         std::string host,
                         std::vector<std::uint16_t> ports,
                         std::size_t concurrency,
                         unsigned timeout_ms,
                         bool verbose)
    : strand_(boost::asio::make_strand(io_)),
      address_(std::move(address)),
      host_(std::move(host)),
      pending_ports_(ports.begin(), ports.end()),
      concurrency_(std::max<std::size_t>(1, concurrency)),
      timeout_ms_(timeout_ms),
      verbose_(verbose) {}

void PortScanner::run() {
    std::cout << "Scanning " << host_ << " (" << address_.to_string() << ")"
              << " | " << pending_ports_.size() << " ports"
              << " | concurrency " << concurrency_
              << " | timeout " << timeout_ms_ << " ms\n\n";

    boost::asio::post(strand_, [this] { scheduleNext(); });

    std::vector<std::thread> workers;
    workers.reserve(concurrency_ > 0 ? concurrency_ - 1 : 0);

    for (std::size_t i = 1; i < concurrency_; ++i)
        workers.emplace_back([this] { io_.run(); });

    io_.run();

    for (auto& worker : workers)
        worker.join();

    std::cout << "\nScan complete.\n";
}

void PortScanner::scheduleNext() {
    while (active_ < concurrency_ && !pending_ports_.empty()) {
        const auto port = pending_ports_.front();
        pending_ports_.pop_front();
        ++active_;
        scanPort(port);
    }
}

void PortScanner::scanPort(std::uint16_t port) {
    std::make_shared<Session>(*this, port)->start();
}

void PortScanner::portFinished() {
    --active_;
    scheduleNext();
}
