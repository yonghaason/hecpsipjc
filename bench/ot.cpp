#include "benchmark.h"
#include "volePSI/Defines.h"
#include "baseline/ot_inner_product.h"
#include "volePSI/UInt84.h"

#include "Common.h"

using namespace volePSI;
using namespace oc;

void runOtModular(const oc::CLP& cmd)
{
    PsoSender sender;
    PsoReceiver recver;

    Timer timer, s, r;

    auto sockets = benchmarkSockets(cmd);

    u64 n = cmd.get<oc::u64>("n");
    u64 nt = cmd.getOr("nt", oc::u64(1));

    recver.init(n, n, 0, 40, block(0, 0), nt);
    sender.init(n, n, 0, 40, block(0, 1), nt);

    recver.setTimer(r);
    sender.setTimer(s);

    PRNG prng(oc::sysRandomSeed());

    std::vector<block> senderSet(n);
    std::vector<uint32_t> senderValue(n);
    std::vector<block> receiverSet(n);
    std::vector<uint32_t> receiverValue(n);
    prng.get(senderSet.data(), n);

    for (u64 i = 0; i < n; ++i)
    {
        senderValue[i] = i;
        receiverValue[i] = -i;
    }

    receiverSet = senderSet;

    uint32_t expected = 0;
    for (u64 i = 0; i < n; ++i)
    {
        if (prng.getBit())
            senderSet[i] = prng.get();
        else
            expected += senderValue[i] * receiverValue[i];
    }

    uint32_t innerprod = 0;
    auto wallBegin = std::chrono::steady_clock::now();
    auto p0 = sender.setup(sockets[0]);
    auto p1 = recver.setup(sockets[1]);

    timer.setTimePoint("start");
    r.setTimePoint("start");
    s.setTimePoint("start");

    eval(p0, p1);
    auto setupEnd = std::chrono::steady_clock::now();

    u64 setupComm = sockets[0].bytesSent() + sockets[1].bytesSent();

    std::cout << "Setup Comm: "
            << " = " << static_cast<double>(setupComm) / (1 << 20)
            << " MiB" << std::endl;

    p0 = sender.sendInnerProd(senderSet, senderValue, sockets[0]);
    p1 = recver.receiveInnerProd(receiverSet, receiverValue, innerprod, sockets[1]);

    eval(p0, p1);
    auto wallEnd = std::chrono::steady_clock::now();

    timer.setTimePoint("end");

    auto totalComm = sockets[0].bytesSent() + sockets[1].bytesSent();
    auto onlineComm = totalComm - setupComm;

    std::cout << "Online Comm: "
            << " = " << static_cast<double>(onlineComm) / (1 << 20)
            << " MiB" << std::endl;
    std::cout << "VOLEPSI_INNERPRODUCT_PERF n=" << n
            << " nt=" << nt
            << " setupBytes=" << setupComm
            << " onlineBytes=" << onlineComm
            << " totalBytes=" << totalComm
            << " setupSeconds=" << std::chrono::duration<double>(setupEnd - wallBegin).count()
            << " onlineSeconds=" << std::chrono::duration<double>(wallEnd - setupEnd).count()
            << " totalSeconds=" << std::chrono::duration<double>(wallEnd - wallBegin).count()
            << std::endl;

    std::cout << timer << std::endl;
    std::cout << "Sender Timer\n" << s << "\nReceiver Timer\n" << r << std::endl;

    if (innerprod != expected)
        throw RTE_LOC;
}

void runOtInteger(const oc::CLP& cmd)
{
    PsoSender sender;
    PsoReceiver recver;

    Timer timer, s, r;

    auto sockets = benchmarkSockets(cmd);

    u64 n = cmd.get<oc::u64>("n");
    u64 nt = cmd.getOr("nt", oc::u64(1));
    if (n == 0 || n > (1ull << 20))
        throw std::invalid_argument("integer bound: 0 < n <= 2^20");
    auto intersectionSize = cmd.isSet("identical") ? n : cmd.getOr("intersection", n / 2);

    recver.init(n, n, 0, 40, block(0, 0), nt);
    sender.init(n, n, 0, 40, block(0, 1), nt);

    recver.setTimer(r);
    sender.setTimer(s);

    PRNG prng(block(0x12345678, 0x9abcdef0));

    std::vector<block> senderSet(n);
    std::vector<PsoSender::Wide> senderValue(n);
    std::vector<block> receiverSet(n);
    std::vector<PsoSender::Wide> receiverValue(n);
    prng.get(senderSet.data(), n);

    for (u64 i = 0; i < n; ++i)
    {
        auto dy = cmd.isSet("maxPayload") ? 0xffffffffull : (i * 2654435761ull + 0x9e3779b9ull) & 0xffffffffull;
        auto dx = cmd.isSet("maxPayload") ? 0xffffffffull : (i * 40503ull + 0x7f4a7c15ull) & 0xffffffffull;
        if (cmd.isSet("zeroPayload")) dy = dx = 0;
        senderValue[i] = store84(dy);
        receiverValue[i] = store84(dx);
    }

    prng.get(receiverSet.data(), n);
    UInt128 expectedInteger = 0;
    for (u64 i = 0; i < intersectionSize; ++i)
    {
        receiverSet[n - 1 - i] = senderSet[i];
        expectedInteger += load84(senderValue[i].data()) * load84(receiverValue[n - 1 - i].data());
    }

    PsoSender::Wide innerprod{};
    const bool measureStages = cmd.isSet("stages");
    PsoIntegerStageBytes senderStages, receiverStages;
    auto flushIfMeasured = [&] {
        if (measureStages) {
            macoro::sync_wait(sockets[0].flush());
            macoro::sync_wait(sockets[1].flush());
        }
    };

    auto wallBegin = std::chrono::steady_clock::now();
    auto p0 = sender.setup(sockets[0]);
    auto p1 = recver.setup(sockets[1]);

    timer.setTimePoint("start");
    r.setTimePoint("start");
    s.setTimePoint("start");

    eval(p0, p1);
    flushIfMeasured();
    auto setupEnd = std::chrono::steady_clock::now();

    const auto senderSetup = sockets[0].bytesSent();
    const auto receiverSetup = sockets[1].bytesSent();
    u64 setupComm = senderSetup + receiverSetup;

    std::cout << "Setup Comm: "
            << " = " << static_cast<double>(setupComm) / (1 << 20)
            << " MiB" << std::endl;

    p0 = sender.sendInnerProdWide(senderSet, senderValue, sockets[0],
        measureStages ? &senderStages : nullptr);
    p1 = recver.receiveInnerProdWide(receiverSet, receiverValue, innerprod, sockets[1],
        measureStages ? &receiverStages : nullptr);

    eval(p0, p1);
    flushIfMeasured();
    auto wallEnd = std::chrono::steady_clock::now();

    timer.setTimePoint("end");

    auto totalComm = sockets[0].bytesSent() + sockets[1].bytesSent();
    auto onlineComm = totalComm - setupComm;

    std::cout << "Online Comm: "
            << " = " << static_cast<double>(onlineComm) / (1 << 20)
            << " MiB" << std::endl;
    std::cout << "VOLEPSI_INNERPRODUCT84_PERF n=" << n
            << " nt=" << nt
            << " setupBytes=" << setupComm
            << " onlineBytes=" << onlineComm
            << " totalBytes=" << totalComm
            << " setupSeconds=" << std::chrono::duration<double>(setupEnd - wallBegin).count()
            << " onlineSeconds=" << std::chrono::duration<double>(wallEnd - setupEnd).count()
            << " totalSeconds=" << std::chrono::duration<double>(wallEnd - wallBegin).count()
            << std::endl;

    std::cout << timer << std::endl;
    std::cout << "Sender Timer\n" << s << "\nReceiver Timer\n" << r << std::endl;

    if (load84(innerprod.data()) != expectedInteger)
        throw std::runtime_error("84-bit integer inner product mismatch");
    if (measureStages) {
        u64 priorSender = 0, priorReceiver = 0;
        auto printStage = [&](const char* name, u64 senderEnd, u64 receiverEnd) {
            const auto senderBytes = senderEnd - priorSender;
            const auto receiverBytes = receiverEnd - priorReceiver;
            std::cout << name << ',' << senderBytes << ',' << receiverBytes << ','
                      << senderBytes + receiverBytes << '\n';
            priorSender = senderEnd;
            priorReceiver = receiverEnd;
        };
        std::cout << "stage,senderSentBytes,receiverSentBytes,totalBytes\n";
        printStage("setup", senderSetup, receiverSetup);
        printStage("cpsi", senderStages.afterCpsi, receiverStages.afterCpsi);
        printStage("clear_ot_1", senderStages.afterFirstClearOt, receiverStages.afterFirstClearOt);
        printStage("clear_ot_2", senderStages.afterSecondClearOt, receiverStages.afterSecondClearOt);
        printStage("multshare_rot", senderStages.afterMultShareRot, receiverStages.afterMultShareRot);
        printStage("multshare_correction_and_result", sockets[0].bytesSent(), sockets[1].bytesSent());
    }
    std::cout << "INTEGER_CORRECT n=" << n << " intersection=" << intersectionSize
              << " maxPayload=" << cmd.isSet("maxPayload") << std::endl;
}
