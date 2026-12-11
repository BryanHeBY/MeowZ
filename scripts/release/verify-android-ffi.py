"""Check one NDK output before it can become a release attachment."""

import re
import subprocess
import sys


def main():
    readelf, library, machine, bits = sys.argv[1:]

    def read(*args):
        return subprocess.check_output([readelf, *args, library], text=True)

    fields = dict(re.findall(r'^\s*(\w+):\s*(.+)$', read('-h'), re.M))
    if fields.get('Machine') != machine or fields.get('Class') != f'ELF{bits}':
        raise SystemExit(f'{library}: wrong ELF architecture {fields}')
    if not fields.get('Type', '').startswith('DYN '):
        raise SystemExit(f'{library}: expected a shared object')
    android_note = re.search(r'NT_ANDROID_TYPE_IDENT\s*\n\s*description data: ([0-9a-f ]+)', read('-n'))
    if not android_note or int.from_bytes(bytes.fromhex(android_note[1])[:4], 'little') != 24:
        raise SystemExit(f'{library}: expected the Android API 24 ELF note')

    dynamic = read('-d')
    if re.findall(r'\(SONAME\).*\[([^]]+)\]', dynamic) != ['libmeowz_ffi.so']:
        raise SystemExit(f'{library}: unexpected SONAME')
    dependencies = set(re.findall(r'\(NEEDED\).*\[([^]]+)\]', dynamic))
    system = {'libandroid.so', 'libc.so', 'libdl.so', 'liblog.so', 'libm.so'}
    if unknown := dependencies - system:
        raise SystemExit(f'{library}: unpackaged shared libraries: {sorted(unknown)}')

    symbols = set(re.findall(r'\bGLOBAL\s+DEFAULT\s+\d+\s+(\w+)', read('--dyn-syms', '-W')))
    expected = {
        'meowz_abi_version', 'meowz_native_version', 'meowz_capabilities', 'meowz_zerotier_api_v1',
        # The Full Android package advertises the tested address and listener contracts.
        'meowz_tun_address_plan_version', 'meowz_android_profile_mixed_version',
        'meowz_engine_create', 'meowz_engine_start', 'meowz_engine_wait_ready',
        'meowz_engine_set_connection_owner_lookup',
        'meowz_engine_get_controller_port', 'meowz_engine_request_stop',
        'meowz_engine_set_dashboard_controller', 'meowz_engine_get_dashboard_controller_port',
        'meowz_engine_wait_stopped', 'meowz_engine_destroy',
        'meowz_attachment_from_fd', 'meowz_attachment_wait_ready',
        'meowz_attachment_request_stop', 'meowz_attachment_wait_stopped',
        'meowz_attachment_destroy',
        'meowz_attachment_from_packets', 'meowz_packets_arm',
        'meowz_packets_submit', 'meowz_packets_drain',
        'meowz_engine_set_network_generation', 'meowz_dns_complete', 'meowz_dns_request_release',
        'meowz_engine_network_changed', 'meowz_engine_get_network_generation',
        'meowz_engine_get_dns_revision', 'meowz_engine_replace_dns',
        'meowz_engine_prepare_dns', 'meowz_engine_prepare_dns_ex', 'meowz_engine_commit_dns',
        'meowz_dns_candidate_release', 'meowz_engine_get_dns_state',
        'meowz_engine_set_dns_validation', 'meowz_engine_get_dns_details',
        'meowz_dns_candidate_get_details', 'meowz_config_validate_ex',
        'meowz_fallback_geoip_create', 'meowz_fallback_geoip_release',
        'meowz_engine_get_provider_states', 'meowz_engine_probe_start',
        'meowz_probe_wait', 'meowz_probe_cancel', 'meowz_probe_release',
        'meowz_engine_set_raw_dns', 'meowz_dns_wire_complete', 'meowz_dns_wire_request_release',
        'meowz_config_validate', 'meowz_engine_error', 'meowz_attachment_error',
        'meowz_engine_set_traffic_context',
        'meowz_engine_record_network_change',
        'meowz_history_read_traffic', 'meowz_history_read_events', 'meowz_history_clear_traffic',
        'meowz_attachment_get_policy_revision', 'meowz_attachment_apply_policy',
        'meowz_scoped_dns_abi_version', 'meowz_engine_set_scoped_dns_v1',
        'meowz_engine_scoped_dns_set_epoch_v1', 'meowz_scoped_dns_complete_v1',
        'meowz_scoped_dns_request_release_v1',
    }
    if missing := expected - symbols:
        raise SystemExit(f'{library}: missing C ABI symbols: {sorted(missing)}')
    if any(symbol.startswith(('Java_', 'JNI_', 'mzt_')) for symbol in symbols):
        raise SystemExit(f'{library}: leaked platform implementation symbols')

    if bits == '64':
        segments = [line.split() for line in read('-l', '-W').splitlines() if line.lstrip().startswith('LOAD ')]
        if not segments or any(int(segment[-1], 0) < 16384 or
                               (int(segment[1], 0) - int(segment[2], 0)) % 16384
                               for segment in segments):
            raise SystemExit(f'{library}: LOAD segments require 16 KiB alignment')


if __name__ == '__main__':
    main()
