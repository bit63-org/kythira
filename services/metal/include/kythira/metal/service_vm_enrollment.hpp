// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file service_vm_enrollment.hpp
/// @brief When and against what an S3 service VM enrolls
///        (.kiro/specs/metal-host-lifecycle/ task 19b, Requirements 8.5,
///        17.5 and 17.6).
///
/// The exchange itself is enrollment.hpp's (`begin_service_vm_enrollment`,
/// `finish_tpm_enrollment`, `begin_renewal` with the service) and the
/// certificate enrollment_issuer.hpp's. What the registry adds is:
///
/// - **Admission** (`service_vm_enrollment_fault`). Only an S3 service VM
///   enrolls here, only on a host whose running layout has one, and only
///   once the host has enrolled and is past `enrolling`. The order is what
///   keeps a service VM from enrolling as its host: both quote the same
///   physical PCRs through hull's TPM proxy, but a host's enrollment is
///   begun only while it is `booting` or `enrolling`, before hull starts
///   any service VM, and a service VM's only after.
/// - **The policy** (`service_vm_pcr_policy`): the host's, which pins its
///   firmware PCRs and expects its image's PCR 11 and its current
///   provisioning file's PCR 15, plus PCR 13 for the helm guest and service
///   VM images systemd-stub measured beside hull, as the image catalog
///   records it for the host's image.
///
/// The service VM's node takes its server identity, rack, spine and power
/// domain from the host's record (Requirement 17.6): its certificate names
/// the host, and the services learn the host's failure domains from
/// `service_link.hpp`'s view, so two services on one host are one failure.

#include <kythira/metal/boot_layer.hpp>
#include <kythira/metal/enrollment.hpp>
#include <kythira/metal/registry.hpp>
#include <kythira/metal/service_layout.hpp>

#include <optional>
#include <string>

namespace kythira::metal {

/// Why `h`'s `service` VM may not enroll now, or nothing.
[[nodiscard]] inline auto service_vm_enrollment_fault(const host_record& h, service_kind service)
    -> std::optional<std::string> {
    if (!enrolls_here(to_string(service))) {
        return "a khold service VM enrolls through ak-khold's cert_request, not here";
    }
    if (h.layout.find(service) == nullptr) {
        return "host " + std::to_string(h.host_id) + " runs no " + std::string(to_string(service)) +
               " service VM";
    }
    if (h.identity.ek_hash.empty()) {
        return "host " + std::to_string(h.host_id) + " has no TPM for a service VM to enroll with";
    }
    using enum host_state;
    const bool running = h.state == checking || h.state == ready || h.state == in_service ||
                         h.state == cordoned || h.state == draining || h.state == drained;
    if (!running || h.certificate_serial.empty()) {
        return "host " + std::to_string(h.host_id) +
               " has not enrolled in this boot; its service VMs enroll after it";
    }
    for (const auto p : firmware_pcrs) {
        if (!h.pinned_pcrs.contains(p)) {
            return "host " + std::to_string(h.host_id) + " has not pinned its firmware PCRs";
        }
    }
    return std::nullopt;
}

/// The policy `host_id`'s `service` VM enrolls and renews under, with
/// `pcr13` the PCR 13 the catalog records for the host's image and its
/// extra files.
[[nodiscard]] inline auto service_vm_pcr_policy(const registry_state_machine<>& sm,
                                                std::uint64_t host_id, service_kind service,
                                                byte_view pcr13) -> tpm2::decoded<pcr_policy> {
    using result = tpm2::decoded<pcr_policy>;
    const auto* h = sm.host(host_id);
    if (h == nullptr) {
        return result::fail("no host " + std::to_string(host_id));
    }
    if (auto f = service_vm_enrollment_fault(*h, service)) {
        return result::fail(*f);
    }
    const auto* image = sm.image(h->image_id);
    if (image == nullptr || image->pcr11.size() != 32) {
        return result::fail("host " + std::to_string(host_id) + " has no image with a PCR 11");
    }
    auto provisioning = provisioning_pcr_for(sm, host_id);
    if (!provisioning) {
        return result::fail("host " + std::to_string(host_id) + " has no provisioning file now");
    }
    pcr_policy host;
    host.image[image_pcr] = image->pcr11;
    host.pinned = h->pinned_pcrs;
    host.provisioning = std::move(provisioning);
    return service_vm_policy(host, pcr13);
}

/// The registered host a service VM's enrollment begins against: the
/// host's own EK, since the VM's TPM is the host's behind hull's proxy.
[[nodiscard]] inline auto service_vm_registered_host(const host_record& h) -> registered_host {
    return {.host_id = h.host_id, .kind = h.kind, .ek_hash = h.identity.ek_hash};
}

}  // namespace kythira::metal
