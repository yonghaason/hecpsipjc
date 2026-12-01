#include "benchmark.h"
#include "coproto/Socket/AsioSocket.h"
#include "coproto/Socket/LocalAsyncSock.h"

#include <charconv>
#include <iostream>
#include <stdexcept>
#include <string_view>

namespace
{
    constexpr std::string_view usage =
        "Usage: pjc <modular|integer|ot-modular|ot-integer> [options]\n"
        "  -n N          elements per party (default 1024)\n"
        "  -nt N         protocol threads (default 1)\n"
        "  -tcp          use loopback TCP (default in-process)\n"
        "  -port N       loopback TCP port (default 18181)\n"
        "  -intersection N | -identical   set the overlap (default N/2)\n"
        "  -zeroPayload | -maxPayload     select boundary payloads\n"
        "  -noise        report the returned BGV noise budget (modular/integer)\n"
        "  -stages       measure exact OT traffic by stage (ot-integer)\n"
        "The ot-modular workload uses its own random overlap and ring inputs.\n";

    oc::CLP parseOptions(int argc, char** argv, std::string_view mode)
    {
        bool otModular = mode == "ot-modular";
        oc::CLP options;
        for (int i = 2; i < argc; ++i)
        {
            std::string arg = argv[i];
            if (arg.empty() || arg[0] != '-')
                throw std::invalid_argument("expected an option, got " + arg);
            auto key = arg.substr(1);
            if (options.isSet(key))
                throw std::invalid_argument("duplicate option " + arg);
            if (key == "tcp" || (key == "stages" && mode == "ot-integer") ||
                (key == "noise" && (mode == "modular" || mode == "integer")) || (!otModular &&
                (key == "identical" || key == "maxPayload" || key == "zeroPayload")))
            {
                options.set(key);
                continue;
            }
            if (key != "n" && key != "nt" && key != "port" &&
                (otModular || key != "intersection"))
                throw std::invalid_argument("unsupported option " + arg);
            if (++i == argc)
                throw std::invalid_argument("missing value for " + arg);
            std::string_view value(argv[i]);
            oc::u64 number = 0;
            auto parsed = std::from_chars(value.data(), value.data() + value.size(), number);
            if (parsed.ec != std::errc{} || parsed.ptr != value.data() + value.size() ||
                (key != "intersection" && number == 0) || (key == "port" && number > 65535))
                throw std::invalid_argument("invalid value for " + arg);
            options.setDefault(key, std::to_string(number));
        }
        options.setDefault("n", 1024);
        if (options.isSet("port") && !options.isSet("tcp"))
            throw std::invalid_argument("-port requires -tcp");
        if (options.isSet("zeroPayload") && options.isSet("maxPayload"))
            throw std::invalid_argument("select one payload mode");
        if (options.isSet("identical") && options.isSet("intersection"))
            throw std::invalid_argument("select one overlap mode");
        if (options.getOr("intersection", oc::u64{}) > options.get<oc::u64>("n"))
            throw std::invalid_argument("intersection exceeds set size");
        return options;
    }
}

std::array<volePSI::Socket, 2> benchmarkSockets(const oc::CLP& options)
{
    if (!options.isSet("tcp"))
    {
        auto sockets = coproto::LocalAsyncSocket::makePair();
        return { std::move(sockets[0]), std::move(sockets[1]) };
    }
    auto address = "127.0.0.1:" + options.getOr("port", std::string("18181"));
    auto& io = coproto::global_io_context();
    coproto::AsioAcceptor acceptor(address, io, 1);
    auto sockets = macoro::sync_wait(macoro::when_all_ready(
        macoro::make_task(std::move(acceptor)), macoro::make_task(coproto::AsioConnect(address, io))));
    return { std::get<0>(sockets).result(), std::get<1>(sockets).result() };
}

int main(int argc, char** argv)
{
    if (argc < 2 || std::string_view(argv[1]) == "--help" || std::string_view(argv[1]) == "-h")
    {
        std::cout << usage;
        return argc < 2 ? 2 : 0;
    }
    try
    {
        std::string_view mode(argv[1]);
        if (mode != "modular" && mode != "integer" && mode != "ot-modular" && mode != "ot-integer")
            throw std::invalid_argument("unknown benchmark " + std::string(mode));
        auto options = parseOptions(argc, argv, mode);
        if (mode == "modular" || mode == "integer")
            runProposed(options, mode == "integer");
        else if (mode == "ot-modular")
            runOtModular(options);
        else
            runOtInteger(options);
        std::cout << "Plaintext reference check passed.\n";
        return 0;
    }
    catch (const std::exception& e)
    {
        std::cerr << "pjc: " << e.what() << '\n';
        return 1;
    }
}
