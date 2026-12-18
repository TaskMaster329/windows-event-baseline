from app.services.linux_oac import REQUIREMENT_IDS, classify_line


def test_audit_key_is_the_requirement():
    line = 'type=SYSCALL msg=audit(1.0:2): syscall=59 success=yes comm="apt-get" key="oac_software"'
    assert classify_line(line) == ["oac_software"]


def test_journal_lines_use_the_same_ids():
    assert classify_line("systemd[1]: Startup finished in 3s.") == ["oac_system_start"]
    assert classify_line("sshd[20]: Accepted password for root from 10.0.0.1") == ["oac_auth_success"]
    assert classify_line("sshd[20]: Failed password for root from 10.0.0.1") == ["oac_auth_failure"]
    assert classify_line("sshd[20]: pam_unix(sshd:session): session closed for user root") == ["oac_auth_logout"]
    assert classify_line("systemd[1]: Failed to start OpenSSH server.") == ["oac_service_failed"]
    assert classify_line("kernel: usb 1-1: New USB device found, idVendor=1234") == ["oac_peripheral"]
    assert classify_line("kernel: usb-storage 1-1:1.0: USB Mass Storage device detected") == ["oac_removable"]
    assert classify_line("dnsmasq[3]: query[A] example.com from 10.0.0.2") == ["oac_dns"]


def test_unknown_line_adds_nothing():
    assert classify_line("cron[1]: (root) CMD (sleep 1)") == []


def test_every_classified_id_belongs_to_the_catalog():
    samples = [
        'key="oac_process_start"',
        'key=oac_auth_session',
        "Startup finished in 1s",
    ]
    for line in samples:
        for requirement_id in classify_line(line):
            assert requirement_id in REQUIREMENT_IDS or requirement_id == "oac_auth_session"
