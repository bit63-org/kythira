# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The metal module's tests (.kiro/specs/metal-host-lifecycle/).
#
# Every module test carries `metal` and `metal-module`. `metal` alone is kept
# for core suites the module builds on, which rightly exist with the module
# off; metal-module.yml asserts that no `metal-module` test exists in a
# module-off build.

include(kythira_test_helpers)
# Test targets here compile at KYTHIRA_TEST_OPTIMIZATION's level, and so
# does every directory below this one (cmake/kythira_test_optimization.cmake).
kythira_apply_test_optimization()
find_package(Python3 REQUIRED COMPONENTS Interpreter)

# add_raft_completion_test plus the module's headers. Binaries and working
# directories go to build/tests/, which the coverage job collects test
# binaries from, as the other modules' do.
function(kythira_metal_test test_name source_file)
    add_raft_completion_test(${test_name} ${source_file})
    target_link_libraries(${test_name} PRIVATE kythira_metal)
    set_target_properties(${test_name} PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    set_tests_properties(${test_name} PROPERTIES
        WORKING_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
endfunction()

# Task 1, Requirement 15.1: KYTHIRA_METAL_ROLES and the start-time check.
kythira_metal_test(metal_roles_test metal_roles_test.cpp)

# Task 1: metal_node links and runs.
add_test(NAME metal_node_self_test COMMAND metal_node --self-test)

set_tests_properties(
    metal_roles_test
    metal_node_self_test
    PROPERTIES LABELS "unit;metal;metal-module" TIMEOUT 60)

# Task 2, Requirements 1.1-1.6: the host registry. The transition table,
# the record rules, client tokens, the codec, and random operations through
# a simulated log with leader changes and snapshot restores.
kythira_metal_test(metal_registry_test metal_registry_test.cpp)
set_tests_properties(metal_registry_test PROPERTIES
    LABELS "unit;metal;metal-module" TIMEOUT 120)

# Task 4a, Requirements 1.5, 5.1, 5.6, 5.7, 16.1, 16.3: the workflow
# engine and boot-node step agent over simulated hosts, with every step
# replayed twice and registry commands lost or duplicated.
kythira_metal_test(metal_workflow_test metal_workflow_test.cpp)
set_tests_properties(metal_workflow_test PROPERTIES
    LABELS "unit;metal;metal-module" TIMEOUT 120)

# Task 5, Requirements 3.1-3.4, 4.1-4.6, 14.5, 15.4 and 16.2: the boot
# layer's core (discovery reports, boot scripts by state, provisioning
# files and their PCR 15, snapshots, the dnsmasq configuration and the boot
# surface with its uplink cut), and seeded mutations through its parsers
# (the sanitizer legs run it too).
kythira_metal_test(metal_boot_layer_test metal_boot_layer_test.cpp)
kythira_metal_test(metal_boot_fuzz_test metal_boot_fuzz_test.cpp)
set_tests_properties(metal_boot_layer_test PROPERTIES
    LABELS "unit;metal;metal-module" TIMEOUT 60)
set_tests_properties(metal_boot_fuzz_test PROPERTIES
    LABELS "unit;metal;metal-module" TIMEOUT 300)

# Task 5b, Requirements 4.4, 4.5, 14.5, 15.2: the boot uplink's calls,
# known by the caller's certificate; the remote uplink and a boot server
# serving its sealed last copy while the data layer is away; the S3 image
# cache and its SigV4-signed fetches; a boot agent apart driving power
# steps over the uplink (5b-2); seeded mutations through the decoders.
kythira_metal_test(metal_boot_uplink_test metal_boot_uplink_test.cpp)
set_tests_properties(metal_boot_uplink_test PROPERTIES
    LABELS "unit;metal;metal-module" TIMEOUT 120)

# Task 14, Requirement 15.3: the registry link a data member serves its
# front ends apart, and the remote registry they read and propose through;
# seeded mutations of its bodies.
kythira_metal_test(metal_registry_link_test metal_registry_link_test.cpp)
set_tests_properties(metal_registry_link_test PROPERTIES
    LABELS "unit;metal;metal-module" TIMEOUT 60)

# Task 5b-2b, Requirement 4.4: the boot node's supervised children (started
# without a shell, restarted with a growing delay, stopped with SIGTERM then
# SIGKILL) and dnsmasq, restarted only when its configuration changes.
kythira_metal_test(metal_boot_children_test metal_boot_children_test.cpp)
set_tests_properties(metal_boot_children_test PROPERTIES
    LABELS "unit;metal;metal-module" TIMEOUT 60)

# Task 11, Requirements 8.1-8.5 and 10.1-10.7: joins, refreshes and drains
# through the service agent over simulated EC2, khold and S3, and the wire
# to a remote service with seeded mutations through its decoders.
kythira_metal_test(metal_service_link_test metal_service_link_test.cpp)
set_tests_properties(metal_service_link_test PROPERTIES
    LABELS "unit;metal;metal-module" TIMEOUT 120)

# Task 19a, Requirements 17.7, 17.8, 17.11 and 12.3: layout changes staged
# and applied at the next boot, the relayout's partial drain and reboot
# check, released drives sanitized, and the socket split.
kythira_metal_test(metal_layout_change_test metal_layout_change_test.cpp)
set_tests_properties(metal_layout_change_test PROPERTIES
    LABELS "unit;metal;metal-module" TIMEOUT 120)

# Task 13, Requirements 12.1-12.4: an image upgrade keeps the data drives
# when khold and S3 can spare the host for a reboot; a role change drains
# every owner, wipes the data drives and boots the new role as the same
# host.
kythira_metal_test(metal_reprovision_test metal_reprovision_test.cpp)
set_tests_properties(metal_reprovision_test PROPERTIES
    LABELS "unit;metal;metal-module" TIMEOUT 120)

# Task 9, Requirements 7.1-7.3: checks before service. The role and service
# VM minimums, the failing checks listed, the report's codec, and a host
# below its minimums failing from checking.
kythira_metal_test(metal_host_checks_test metal_host_checks_test.cpp)
set_tests_properties(metal_host_checks_test PROPERTIES
    LABELS "unit;metal;metal-module" TIMEOUT 120)

# Task 9b: the self-check report on the wire, signed by the host and
# verified by the data layer, through the boot surface and the uplink.
kythira_metal_test(metal_host_checks_wire_test metal_host_checks_wire_test.cpp)
set_tests_properties(metal_host_checks_wire_test PROPERTIES
    LABELS "unit;metal;metal-module" TIMEOUT 120)

# Task 7b-1: a role image's self-check report read from a sysfs tree and
# its drives' health commands (the post is in metal_host_checks_wire_test,
# and signed in swtpm in metal_host_attestation_swtpm).
kythira_metal_test(metal_image_checks_test metal_image_checks_test.cpp)
set_tests_properties(metal_image_checks_test PROPERTIES
    LABELS "unit;metal;metal-module" TIMEOUT 60)

# Task 12a, Requirements 11.1-11.7, 13.1: revoke before the wipe, the
# one-use wipe token, the per-drive report, and lost hosts retired unwiped.
kythira_metal_test(metal_wipe_test metal_wipe_test.cpp)
set_tests_properties(metal_wipe_test PROPERTIES
    LABELS "unit;metal;metal-module" TIMEOUT 120)

# Task 10a, Requirements 5.1, 5.2, 5.7: the redfish driver against
# recorded BMC exchanges, and the BMC credentials unsealed with KMS.
kythira_metal_test(metal_redfish_test metal_redfish_test.cpp)
set_tests_properties(metal_redfish_test PROPERTIES
    LABELS "unit;metal;metal-module" TIMEOUT 120)

# Task 10b, Requirements 5.1, 5.3, 5.7: the ipmi driver's command lines
# and recorded answers, and run_command against real children.
kythira_metal_test(metal_ipmi_test metal_ipmi_test.cpp)
set_tests_properties(metal_ipmi_test PROPERTIES
    LABELS "unit;metal;metal-module" TIMEOUT 120)

# Task 10d, Requirements 5.1-5.3, 16.5: the boot node's per-host BMC
# drivers, built once per power setting with the login unsealed then.
kythira_metal_test(metal_bmc_drivers_test metal_bmc_drivers_test.cpp)
set_tests_properties(metal_bmc_drivers_test PROPERTIES
    LABELS "unit;metal;metal-module" TIMEOUT 120)

# Task 16c, Requirements 5.1, 5.4, 17.7: the helm power driver and the helm
# drive sanitizer over the EC2 module's helm relay.
kythira_metal_test(metal_helm_driver_test metal_helm_driver_test.cpp)
set_tests_properties(metal_helm_driver_test PROPERTIES
    LABELS "unit;metal;metal-module" TIMEOUT 120)

# Task 12b, Requirements 11.2, 11.4: the wipe report's JSON, through the
# boot surface beside the data layer and over the uplink from apart.
kythira_metal_test(metal_wipe_wire_test metal_wipe_wire_test.cpp)
set_tests_properties(metal_wipe_wire_test PROPERTIES
    LABELS "unit;metal;metal-module" TIMEOUT 120)

# Task 3, Requirements 2.1-2.5: the admin API over a local registry, with
# requests signed as the CLI signs them; and the CLI itself.
kythira_metal_test(metal_api_test metal_api_test.cpp)
add_test(NAME kythira_metal_cli_help COMMAND kythira-metal --help)
set_tests_properties(kythira_metal_cli_help PROPERTIES
    PASS_REGULAR_EXPRESSION "declare-host-lost +DeclareHostLost")
add_test(NAME kythira_metal_cli_dry_run
    COMMAND kythira-metal --endpoint https://metal.test:8443 --dry-run
            cordon-host "{\"HostId\":1}")
set_tests_properties(kythira_metal_cli_dry_run PROPERTIES
    ENVIRONMENT "AWS_ACCESS_KEY_ID=AKIATEST;AWS_SECRET_ACCESS_KEY=test-secret"
    PASS_REGULAR_EXPRESSION "X-Amz-Target: KythiraMetal_20261127.CordonHost.*ClientToken")
set_tests_properties(metal_api_test kythira_metal_cli_help kythira_metal_cli_dry_run PROPERTIES
    LABELS "unit;metal;metal-module" TIMEOUT 60)

# Task 8, Requirements 6.1-6.6, 9.1-9.2 and 16.2: TPM enrollment. The TPM
# structures, MakeCredential and signatures against swtpm-recorded vectors
# (metal_tpm_vectors.hpp, from tools/gen_swtpm_vectors.py) and a credential
# tpm2-tools made; enrollment, renewal, windows and the issuer; the JSON
# messages; and seeded mutations through every decoder (the sanitizer legs
# run it too).
kythira_metal_test(metal_tpm2_test metal_tpm2_test.cpp)
kythira_metal_test(metal_enrollment_json_test metal_enrollment_json_test.cpp)
kythira_metal_test(metal_enrollment_fuzz_test metal_enrollment_fuzz_test.cpp)
set_tests_properties(metal_tpm2_test metal_enrollment_json_test PROPERTIES
    LABELS "unit;metal;metal-module" TIMEOUT 60)
set_tests_properties(metal_enrollment_fuzz_test PROPERTIES
    LABELS "unit;metal;metal-module" TIMEOUT 300)
# The issuer signs with core's in-process CA.
if(TARGET certificate_authority)
    kythira_metal_test(metal_enrollment_test metal_enrollment_test.cpp)
    target_link_libraries(metal_enrollment_test PRIVATE certificate_authority)
    set_tests_properties(metal_enrollment_test PROPERTIES
        LABELS "unit;metal;metal-module" TIMEOUT 120)
    # Task 8b, Requirements 6.1, 6.4, 6.6, 9.2: the data layer serving
    # enrollment and renewal from the registry, with a simulated TPM.
    kythira_metal_test(metal_enrollment_service_test metal_enrollment_service_test.cpp)
    target_link_libraries(metal_enrollment_service_test PRIVATE certificate_authority)
    set_tests_properties(metal_enrollment_service_test PROPERTIES
        LABELS "unit;metal;metal-module" TIMEOUT 120)
    # Task 7a, Requirements 6.1-6.5: a role image's half of enrollment
    # in raw TPM commands (host_attestation.hpp, image_init.hpp
    # enroll_host). The swtpm suite enrolls, renews and is cordoned
    # through the data layer's own handlers; registered only where swtpm
    # is found.
    kythira_metal_test(metal_host_attestation_test metal_host_attestation_test.cpp)
    target_link_libraries(metal_host_attestation_test PRIVATE certificate_authority
        kythira_test_support OpenSSL::SSL)
    set_tests_properties(metal_host_attestation_test PROPERTIES
        LABELS "unit;metal;metal-module" TIMEOUT 60)
    find_program(KYTHIRA_METAL_SWTPM swtpm)
    if(KYTHIRA_METAL_SWTPM)
        add_test(NAME metal_host_attestation_swtpm
            COMMAND metal_host_attestation_test --run_test=swtpm_suite)
        set_tests_properties(metal_host_attestation_swtpm PROPERTIES
            ENVIRONMENT "KYTHIRA_METAL_SWTPM=${KYTHIRA_METAL_SWTPM}"
            WORKING_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
            LABELS "unit;metal;metal-module" TIMEOUT 120)
    else()
        message(STATUS "metal_host_attestation_swtpm off (swtpm not found)")
    endif()
    # Task 12c: the wipe image's steps against scripted NVMe and ATA
    # drives, its report through the data layer's own handler, and
    # TPM2_Clear against swtpm (the swtpm suite, where it is found).
    kythira_metal_test(metal_wipe_image_test metal_wipe_image_test.cpp)
    target_link_libraries(metal_wipe_image_test PRIVATE certificate_authority
        kythira_test_support OpenSSL::SSL)
    set_tests_properties(metal_wipe_image_test PROPERTIES
        LABELS "unit;metal;metal-module" TIMEOUT 60)
    if(KYTHIRA_METAL_SWTPM)
        add_test(NAME metal_wipe_image_swtpm
            COMMAND metal_wipe_image_test --run_test=swtpm_suite)
        set_tests_properties(metal_wipe_image_swtpm PROPERTIES
            ENVIRONMENT "KYTHIRA_METAL_SWTPM=${KYTHIRA_METAL_SWTPM}"
            WORKING_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
            LABELS "unit;metal;metal-module" TIMEOUT 120)
    endif()
else()
    message(STATUS "metal_enrollment_test, metal_enrollment_service_test: skipped (needs certificate_authority)")
endif()

# Task 8: an enrollment against a real TPM: metal_tpm_tool is the data
# layer, swtpm with tpm2-tools the host (ActivateCredential, quote, a TLS
# key, certify and a CSR made in the TPM). Registered only where swtpm and
# tpm2-tools are found at configure time (metal-module.yml installs both),
# as hsm_tpm2_sealer_test does: the Build & Test legs allow no skips, so a
# test that skipped there would fail the run. The script still exits 77
# if a tool disappears between configure and test.
add_executable(metal_tpm_tool metal_tpm_tool.cpp)
target_link_libraries(metal_tpm_tool PRIVATE kythira_metal)
target_compile_features(metal_tpm_tool PRIVATE cxx_std_23)
find_program(KYTHIRA_METAL_SWTPM swtpm)
find_program(KYTHIRA_METAL_TPM2_QUOTE tpm2_quote)
find_program(KYTHIRA_METAL_TPM2_ACTIVATE tpm2_activatecredential)
if(KYTHIRA_METAL_SWTPM AND KYTHIRA_METAL_TPM2_QUOTE AND KYTHIRA_METAL_TPM2_ACTIVATE)
    add_test(NAME metal_swtpm_enrollment
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tools/swtpm_enrollment_check.py"
                $<TARGET_FILE:metal_tpm_tool>)
    set_tests_properties(metal_swtpm_enrollment PROPERTIES
        LABELS "unit;metal;metal-module" TIMEOUT 300 SKIP_RETURN_CODE 77)
else()
    message(STATUS "metal_swtpm_enrollment off (swtpm or tpm2-tools not found)")
endif()

# Task 6a, Requirements 3.1-3.4 and 4.2: the boot node's iPXE binary.
# The embedded script and the URLs build.sh refuses, offline; and, where
# QEMU and OVMF are, two builds of the same inputs giving the same bytes
# and the binary network-booted in QEMU, chaining a boot node Kythira's
# CA signed for and refusing one another CA did. That check fetches the
# pinned iPXE commit unless KYTHIRA_METAL_IPXE_SRC names a checkout.
set(_ipxe_build "${CMAKE_CURRENT_SOURCE_DIR}/../images/ipxe/build.sh")
add_test(NAME metal_ipxe_script
    COMMAND "${_ipxe_build}" --boot-url https://boot-1.az1.test:8480 --print-script)
set_tests_properties(metal_ipxe_script PROPERTIES
    PASS_REGULAR_EXPRESSION "chain --autofree https://boot-1\\.az1\\.test:8480/v1/boot\\?mac=\\$\\{net0/mac\\}")
add_test(NAME metal_ipxe_refuses_a_path
    COMMAND "${_ipxe_build}" --boot-url "https://boot-1.az1.test:8480/x" --print-script)
add_test(NAME metal_ipxe_refuses_plain_http
    COMMAND "${_ipxe_build}" --boot-url "http://boot-1.az1.test" --print-script)
add_test(NAME metal_ipxe_refuses_expansions
    COMMAND "${_ipxe_build}" --boot-url "https://\${ip}" --print-script)
set_tests_properties(metal_ipxe_refuses_a_path metal_ipxe_refuses_plain_http
    metal_ipxe_refuses_expansions PROPERTIES WILL_FAIL TRUE)
set_tests_properties(metal_ipxe_script metal_ipxe_refuses_a_path metal_ipxe_refuses_plain_http
    metal_ipxe_refuses_expansions PROPERTIES LABELS "unit;metal;metal-module" TIMEOUT 30)
find_program(KYTHIRA_METAL_QEMU qemu-system-x86_64)
if(KYTHIRA_METAL_QEMU AND EXISTS /usr/share/OVMF/OVMF_CODE_4M.fd)
    add_test(NAME metal_ipxe_boot
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tools/ipxe_boot_check.py"
                "${_ipxe_build}")
    set_tests_properties(metal_ipxe_boot PROPERTIES
        LABELS "unit;metal;metal-module" TIMEOUT 900 SKIP_RETURN_CODE 77)
else()
    message(STATUS "metal_ipxe_boot off (qemu-system-x86_64 or OVMF not found)")
endif()

# Task 6b, Requirements 3.1-3.4: the discovery image's program apart from
# the machine: TPM command framing, the sysfs inventory, the HTTPS client
# against a test PKI, and the discovery steps. The swtpm suite sends the
# same commands to swtpm (CreatePrimary with the EK template, PCR extend
# and read); like metal_swtpm_enrollment it is registered only where
# swtpm is found at configure time.
kythira_metal_test(metal_image_test metal_image_test.cpp)
target_link_libraries(metal_image_test PRIVATE kythira_test_support OpenSSL::SSL)
set_tests_properties(metal_image_test PROPERTIES
    LABELS "unit;metal;metal-module" TIMEOUT 60)
if(KYTHIRA_METAL_SWTPM)
    add_test(NAME metal_host_tpm_swtpm
        COMMAND metal_image_test --run_test=swtpm_suite)
    set_tests_properties(metal_host_tpm_swtpm PROPERTIES
        ENVIRONMENT "KYTHIRA_METAL_SWTPM=${KYTHIRA_METAL_SWTPM}"
        WORKING_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
        LABELS "unit;metal;metal-module" TIMEOUT 60)
else()
    message(STATUS "metal_host_tpm_swtpm off (swtpm not found)")
endif()

# Task 7b-2b, Requirements 4.4, 7.3 and 7.4: the host image's data drives
# (ordered by serial, formatted only when blank, a file system that will
# not mount never formatted again) and its service's settings.
kythira_metal_test(metal_image_drives_test metal_image_drives_test.cpp)
set_tests_properties(metal_image_drives_test PROPERTIES
    LABELS "unit;metal;metal-module" TIMEOUT 60)

# khold-block-service task 32, Requirement 22.1: the khold service VM
# image's settings and the ak-khold command its init runs. Service VMs run
# only on cardless antikythera hosts, so only a build with them has it
# (CONFIG_ANTIKYTHERA_CARDLESS_HOSTS, antikythera's cardless-host-option).
if(KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS)
    kythira_metal_test(metal_image_khold_vm_test metal_image_khold_vm_test.cpp)
    set_tests_properties(metal_image_khold_vm_test PROPERTIES
        LABELS "unit;metal;metal-module" TIMEOUT 60)
endif()

# az-cold-start task 4, Requirements 4.1-4.4: a host image's last-known-
# good copy (the drive 0 layout, its record, the boot node's answer, the
# copies kept and moved); the swtpm suite seals its keys to PCRs 7, 11 and
# 15 and finds them sealed once PCR 15 changes.
kythira_metal_test(metal_boot_cache_test metal_boot_cache_test.cpp)
target_link_libraries(metal_boot_cache_test PRIVATE kythira_test_support OpenSSL::SSL)
set_tests_properties(metal_boot_cache_test PROPERTIES
    LABELS "unit;metal;metal-module" TIMEOUT 60)
if(KYTHIRA_METAL_SWTPM)
    add_test(NAME metal_boot_cache_swtpm
        COMMAND metal_boot_cache_test --run_test=swtpm_suite)
    set_tests_properties(metal_boot_cache_swtpm PROPERTIES
        ENVIRONMENT "KYTHIRA_METAL_SWTPM=${KYTHIRA_METAL_SWTPM}"
        WORKING_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
        LABELS "unit;metal;metal-module" TIMEOUT 120)
endif()

# Task 7b-2a, Requirements 4.4 and 6.1: the TPM key provider. The key
# file and configuration codecs always; the swtpm suite loads the module
# into a library context pointed at swtpm and runs the certificate check,
# signatures and mTLS handshakes a node binary makes with its key.
kythira_metal_test(metal_tpm_provider_test metal_tpm_provider_test.cpp)
target_link_libraries(metal_tpm_provider_test PRIVATE OpenSSL::SSL)
set_tests_properties(metal_tpm_provider_test PROPERTIES
    LABELS "unit;metal;metal-module" TIMEOUT 60)
if(KYTHIRA_METAL_SWTPM)
    target_compile_definitions(metal_tpm_provider_test PRIVATE
        KYTHIRA_METAL_TPM_PROVIDER_MODULE="$<TARGET_FILE:kythira-metal-tpm>")
    add_dependencies(metal_tpm_provider_test kythira-metal-tpm)
    add_test(NAME metal_tpm_provider_swtpm
        COMMAND metal_tpm_provider_test --run_test=swtpm_suite)
    set_tests_properties(metal_tpm_provider_swtpm PROPERTIES
        ENVIRONMENT "KYTHIRA_METAL_SWTPM=${KYTHIRA_METAL_SWTPM}"
        WORKING_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
        LABELS "unit;metal;metal-module" TIMEOUT 120)
else()
    message(STATUS "metal_tpm_provider_swtpm off (swtpm not found)")
endif()

# Task 6b-2, Requirements 3.1-3.4 and 4.2: the discovery image, signed
# and network-booted in QEMU under Secure Boot with swtpm by the patched
# iPXE binary, reporting the VM to a boot node played over HTTPS, and the
# same image signed with another key refused. It needs a kernel from
# images/kernel/build.sh --build, which takes minutes, so it is
# registered only when KYTHIRA_METAL_IMAGE_KERNEL names one; the Metal
# Module workflow's images job runs the check directly.
set(KYTHIRA_METAL_IMAGE_KERNEL "" CACHE FILEPATH
    "bzImage from services/metal/images/kernel/build.sh, for metal_discovery_boot")
if(KYTHIRA_METAL_IMAGE_KERNEL AND KYTHIRA_METAL_QEMU AND KYTHIRA_METAL_SWTPM
   AND EXISTS /usr/share/OVMF/OVMF_CODE_4M.secboot.fd)
    add_test(NAME metal_discovery_boot
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tools/discovery_boot_check.py"
                --kernel "${KYTHIRA_METAL_IMAGE_KERNEL}"
                --init $<TARGET_FILE:kythira-metal-image>
                --uki-build "${CMAKE_CURRENT_SOURCE_DIR}/../images/uki/build.sh"
                --ipxe-build "${_ipxe_build}")
    set_tests_properties(metal_discovery_boot PROPERTIES
        LABELS "unit;metal;metal-module" TIMEOUT 1200 SKIP_RETURN_CODE 77)
    # Task 15a-2: one machine from discovery to retirement against the
    # daemon; the workflow's lifecycle job runs it on the build's binaries.
    if(TARGET metal_node AND TARGET kythira-metal)
        add_test(NAME metal_lifecycle_boot
            COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tools/lifecycle_boot_check.py"
                    --node $<TARGET_FILE:metal_node>
                    --cli $<TARGET_FILE:kythira-metal>
                    --kernel "${KYTHIRA_METAL_IMAGE_KERNEL}"
                    --init $<TARGET_FILE:kythira-metal-image>
                    --uki-build "${CMAKE_CURRENT_SOURCE_DIR}/../images/uki/build.sh"
                    --ipxe-build "${_ipxe_build}")
        set_tests_properties(metal_lifecycle_boot PROPERTIES
            LABELS "unit;metal;metal-module" TIMEOUT 2400 SKIP_RETURN_CODE 77)
        # Task 15b: a storage and a diskless host together on a bridged
        # network whose boot node runs dnsmasq for proxyDHCP and TFTP. It
        # makes its own network namespace, so it skips (77) unless run as
        # root; the workflow's network job runs it under sudo.
        add_test(NAME metal_network_boot
            COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tools/network_boot_check.py"
                    --node $<TARGET_FILE:metal_node>
                    --cli $<TARGET_FILE:kythira-metal>
                    --kernel "${KYTHIRA_METAL_IMAGE_KERNEL}"
                    --init $<TARGET_FILE:kythira-metal-image>
                    --uki-build "${CMAKE_CURRENT_SOURCE_DIR}/../images/uki/build.sh"
                    --ipxe-build "${_ipxe_build}")
        set_tests_properties(metal_network_boot PROPERTIES
            LABELS "unit;metal;metal-module" TIMEOUT 3000 SKIP_RETURN_CODE 77)
    endif()
endif()

# Task 7c-2, Requirements 17.4-17.5: the S3 service VM image built from a
# kernel tree and booted in QEMU on the software TPM its host enrolled
# with; the VM enrolls after the host and serves TLS with its own
# certificate. The image build compiles a kernel, so the check is
# registered only when KYTHIRA_METAL_KERNEL_SRC names a tree and
# KYTHIRA_METAL_SERVICE_VM_NODE a node binary to put in the image (any
# that serves TLS from KYTHIRA_NODE_TLS_*, e.g. khold_node, which is
# another module's and so named by path); the Metal Module workflow's
# service-vm job runs it directly. Only with cardless antikythera hosts,
# beside whose helm service VMs run (CONFIG_ANTIKYTHERA_CARDLESS_HOSTS).
set(KYTHIRA_METAL_KERNEL_SRC "" CACHE PATH
    "Linux source tree for metal_service_vm_boot (images/kernel/build.sh --src)")
set(KYTHIRA_METAL_SERVICE_VM_NODE "" CACHE FILEPATH
    "Node binary for metal_service_vm_boot's image")
if(KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
   AND KYTHIRA_METAL_KERNEL_SRC AND KYTHIRA_METAL_SERVICE_VM_NODE AND KYTHIRA_METAL_QEMU
   AND KYTHIRA_METAL_SWTPM AND TARGET metal_node AND TARGET kythira-metal
   AND TARGET kythira-metal-tpm)
    add_test(NAME metal_service_vm_boot
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tools/service_vm_boot_check.py"
                --node $<TARGET_FILE:metal_node>
                --cli $<TARGET_FILE:kythira-metal>
                --init $<TARGET_FILE:kythira-metal-image>
                --uki-build "${CMAKE_CURRENT_SOURCE_DIR}/../images/uki/build.sh"
                --kernel-src "${KYTHIRA_METAL_KERNEL_SRC}"
                --service "${KYTHIRA_METAL_SERVICE_VM_NODE}"
                --provider $<TARGET_FILE:kythira-metal-tpm>
                --build-dir "${CMAKE_CURRENT_BINARY_DIR}/service-vm-image")
    set_tests_properties(metal_service_vm_boot PROPERTIES
        LABELS "unit;metal;metal-module" TIMEOUT 3600 SKIP_RETURN_CODE 77)
endif()

kythira_scale_test_timeouts()

# Task 4b: the module as whole in-process nodes over kythira_node's Beast
# Raft transport (cmd/metal_node/metal_module.hpp): a simulated host driven
# to service and kept across a restart, a follower's redirect, a leader
# stopped mid-workflow, the settings a member refuses, and (task 5b-2) a
# boot node apart over the mutual-TLS boot uplink. Built where the
# daemon is (KYTHIRA_METAL_MODULE_AVAILABLE, cmd/); add_beast_test is
# tests/'s helper, defined before this directory, and pools the compile in
# heavy_tu.
if(KYTHIRA_METAL_MODULE_AVAILABLE)
    find_package(Threads REQUIRED)
    add_beast_test(metal_module_test metal_module_test.cpp)
    # Task 10d, Requirements 5.1, 16.5: the Redfish HTTPS that speaks only
    # to the pinned BMC certificate, against a local HTTPS server.
    add_beast_test(metal_bmc_https_test metal_bmc_https_test.cpp)
    target_link_libraries(metal_bmc_https_test PRIVATE
        kythira_metal_node_common kythira_test_support Threads::Threads)
    set_tests_properties(metal_bmc_https_test PROPERTIES
        LABELS "unit;metal;metal-module" TIMEOUT 120)
    target_link_libraries(metal_module_test PRIVATE
        kythira_metal_node_common kythira_test_support Threads::Threads)
    # Task 5b-2's boot node apart dials the uplink over mutual TLS with
    # certificates from metal_test_pki.hpp, a throwaway PKI beside the test.
    set_target_properties(metal_module_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    set_tests_properties(metal_module_test PROPERTIES
        WORKING_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
        LABELS "integration;metal;metal-module" TIMEOUT 300)

    # Task 4c: every workflow in containers under Docker and rootless
    # Podman, members killed on the way (docker/; its targets are
    # docker-metal-node-image and docker-metal-node-tests).
    add_subdirectory(docker)
endif()
