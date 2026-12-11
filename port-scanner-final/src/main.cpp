#include "PortScanner.hpp"

#include <boost/asio.hpp>
#include <algorithm>
#include <cctype>
#include <exception>
#include <iostream>
#include <set>
#include <string>
#include <vector>

namespace {
void printHelp(const char* program) {
    std::cout
        << "TCP Port Scanner (authorized systems only)\n\n"
        << "Usage:\n  " << program
        << " --host <IP-or-domain> [options]\n\n"
        << "Options:\n"
        << "  -i, --host       Target IP address or domain name (required)\n"
        << "  -p, --ports      Ports: 1-1024 or 22,80,443 or 1-100,443\n"
        << "                   Default: 1-1024\n"
        << "  -t, --threads    Worker threads / max concurrent ports (default: 20)\n"
        << "  -e, --timeout    Connect/read timeout in milliseconds (default: 1000)\n"
        << "  -v, --verbose    Show received service banners when available\n"
        << "  -h, --help       Show this help\n\n"
        << "Example:\n  " << program
        << " --host 127.0.0.1 --ports 1-1000 --threads 50 --timeout 800 -v\n";
}

unsigned parseNumber(const std::string& value, const std::string& label,
                     unsigned minimum, unsigned maximum) {
    if (value.empty()) throw std::runtime_error("Missing value for " + label);
    std::size_t used = 0;
    unsigned long parsed = 0;
    try { parsed = std::stoul(value, &used); }
    catch (...) { throw std::runtime_error("Invalid " + label + ": " + value); }
    if (used != value.size() || parsed < minimum || parsed > maximum)
        throw std::runtime_error("Invalid " + label + ": " + value);
    return static_cast<unsigned>(parsed);
}

std::vector<std::uint16_t> parsePorts(const std::string& input) {
    std::set<unsigned> unique_ports;
    std::size_t start = 0;

    while (start < input.size()) {
        const auto comma = input.find(',', start);
        const std::string item = input.substr(
            start, comma == std::string::npos ? std::string::npos : comma - start);

        if (item.empty()) throw std::runtime_error("Empty item in --ports");

        const auto dash = item.find('-');
        if (dash == std::string::npos) {
            unique_ports.insert(parseNumber(item, "port", 1, 65535));
        } else {
            if (item.find('-', dash + 1) != std::string::npos)
                throw std::runtime_error("Invalid port range: " + item);
            const unsigned first = parseNumber(item.substr(0, dash), "port", 1, 65535);
            const unsigned last = parseNumber(item.substr(dash + 1), "port", 1, 65535);
            if (first > last) throw std::runtime_error("Port range start must be <= end");
            if (last - first > 20000)
                throw std::runtime_error("A single range may contain at most 20001 ports");
            for (unsigned port = first; port <= last; ++port)
                unique_ports.insert(port);
        }

        if (comma == std::string::npos) break;
        start = comma + 1;
        if (start == input.size()) throw std::runtime_error("Trailing comma in --ports");
    }

    if (unique_ports.empty()) throw std::runtime_error("No ports selected");
    std::vector<std::uint16_t> result;
    result.reserve(unique_ports.size());
    for (unsigned port : unique_ports)
        result.push_back(static_cast<std::uint16_t>(port));
    return result;
}
}

int main(int argc, char* argv[]) {
    try {
        std::string host;
        std::string ports_text = "1-1024";
        unsigned threads = 20;
        unsigned timeout_ms = 1000;
        bool verbose = false;

        for (int i = 1; i < argc; ++i) {
            const std::string arg = argv[i];

            if (arg == "-h" || arg == "--help") {
                printHelp(argv[0]);
                return 0;
            } else if (arg == "-v" || arg == "--verbose") {
                verbose = true;
            } else if (arg == "-i" || arg == "--host" ||
                       arg == "-p" || arg == "--ports" ||
                       arg == "-t" || arg == "--threads" ||
                       arg == "-e" || arg == "--timeout") {
                if (i + 1 >= argc)
                    throw std::runtime_error("Missing value after " + arg);
                const std::string value = argv[++i];

                if (arg == "-i" || arg == "--host") host = value;
                else if (arg == "-p" || arg == "--ports") ports_text = value;
                else if (arg == "-t" || arg == "--threads")
                    threads = parseNumber(value, "thread count", 1, 256);
                else
                    timeout_ms = parseNumber(value, "timeout", 100, 30000);
            } else {
                throw std::runtime_error("Unknown option: " + arg);
            }
        }

        if (host.empty()) {
            printHelp(argv[0]);
            throw std::runtime_error("Target host is required");
        }

        const auto ports = parsePorts(ports_text);

        // Resolve a domain name to an IP address before starting the scan.
        boost::asio::io_context resolver_io;
        boost::asio::ip::tcp::resolver resolver(resolver_io);
        const auto results = resolver.resolve(host, "");
        if (results.empty()) throw std::runtime_error("Could not resolve target host");

        const auto address = results.begin()->endpoint().address();

        PortScanner scanner(address, host, ports, threads, timeout_ms, verbose);
        scanner.run();
    } catch (const std::exception& ex) {
        std::cerr << "Error: " << ex.what() << "\n";
        return 1;
    }

    return 0;
}
