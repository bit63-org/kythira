// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// What this build of the metal module was configured with
// (antikythera's .kiro/specs/cardless-host-option/, Requirement 3).
// services/metal/CMakeLists.txt puts KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
// (0 or 1, from CONFIG_ANTIKYTHERA_CARDLESS_HOSTS) on kythira_metal, so
// every target that links the module sees the same value. A file that
// tests the macro without that target would read 0 and silently drop the
// code, hence the #error.

#include <string_view>

#ifndef KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
#error "KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS is not defined: link kythira_metal"
#endif

namespace kythira::metal {

/// Support for antikythera hosts without a helm card (profile `kvm`):
/// helm in KVM guests on the host, its keys in the host's TPM or in
/// software (trusts `hosted_tpm` / `hosted_software`), and the service
/// VMs hull runs beside it. Off by default.
inline constexpr bool cardless_hosts_built = KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS != 0;

/// The reason every refusal gives when the support is not built in.
inline constexpr std::string_view cardless_hosts_off =
    "cardless antikythera hosts are not enabled in this build "
    "(CONFIG_ANTIKYTHERA_CARDLESS_HOSTS)";

}  // namespace kythira::metal
