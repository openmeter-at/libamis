// SPDX-License-Identifier: MIT
// libamis - portable reader core for the Siemens AMIS smart meter (Netz Oberoesterreich).
#pragma once

#define LIBAMIS_VERSION "0.6.0"
// The same as a number for #if checks: MAJOR * 10000 + MINOR * 100 + PATCH (new in 0.6.0, so a missing
// LIBAMIS_VERSION_NUM means 0.5.0 or older)
#define LIBAMIS_VERSION_NUM 600

#include "amis_aes128.h"
#include "amis_reader.h"
#include "amis_iec.h"  // optional, see the warning there
