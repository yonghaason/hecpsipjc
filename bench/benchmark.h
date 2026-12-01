#pragma once

#include <array>
#include "cryptoTools/Common/CLP.h"
#include "volePSI/Defines.h"

std::array<volePSI::Socket, 2> benchmarkSockets(const oc::CLP& options);
void runProposed(const oc::CLP& options, bool integer);
void runOtModular(const oc::CLP& options);
void runOtInteger(const oc::CLP& options);
