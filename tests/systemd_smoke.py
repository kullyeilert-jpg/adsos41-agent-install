#!/usr/bin/env python3
"""Containerized systemd dynamic smoke harness for AdsOS 4.1 Agent installer.

Builds an ephemeral ubuntu:24.04 + systemd + python3 + openssl container (zero
host mutations, zero sudo), boots real PID 1 systemd, compiles a minimal ELF
stub `adsos4-agent` binary, starts local TLS 1.3 / mTLS / Ed25519 DSSE origin
servers inside the container, and runs all 5 end-to-end installer smoke
scenarios as root against real `systemctl` and `/proc/<pid>/exe`:

  1. systemd install & real /proc/<pid>/exe + SHA-256 verification (ready: true)
  2. DSSE signature / binary byte / policy mismatch REFUSED (exit 2, live PID/binary unchanged)
  3. --layout node-mtls untrusted-CA negative (REFUSED, v1 intact) & positive upgrade (v2 active)
  4. AGT-03 automatic rollback on failing signed candidate (restore_agent_snapshot + restart, v1 active)
  5. uninstall --purge-state --retain-root byte-for-byte preservation + overlapping/symlink refusal
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTALLER_PATH = ROOT / "install" / "adsos4_agent_install.py"
DEFAULT_IMAGE_TAG = "adsos41-agent-install-systemd-smoke:ubuntu2404"

STUB_AGENT_C = r'''
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef AGENT_VERSION
#define AGENT_VERSION "4.1.1"
#endif

static volatile sig_atomic_t keep_running = 1;

static void handle_sig(int sig) {
    (void)sig;
    keep_running = 0;
}

static int run_cmd(char *const argv[]) {
    pid_t pid = fork();
    if (pid < 0) {
        return -1;
    }
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        execvp(argv[0], argv);
        _exit(127);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        return -1;
    }
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    return 1;
}

static int run_cmd_capture(char *const argv[], char *buf, size_t cap) {
    int pipefd[2];
    if (pipe(pipefd) != 0) {
        return -1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }
    if (pid == 0) {
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        close(pipefd[1]);
        execvp(argv[0], argv);
        _exit(127);
    }
    close(pipefd[1]);
    size_t total = 0;
    while (total + 1 < cap) {
        ssize_t n = read(pipefd[0], buf + total, cap - 1 - total);
        if (n <= 0) {
            break;
        }
        total += (size_t)n;
    }
    buf[total] = '\0';
    close(pipefd[0]);
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        return -1;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}

static int mkdir_p(const char *path, mode_t mode) {
    char tmp[1024];
    snprintf(tmp, sizeof(tmp), "%s", path);
    size_t len = strlen(tmp);
    if (len == 0) {
        return -1;
    }
    if (tmp[len - 1] == '/') {
        tmp[len - 1] = '\0';
    }
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, mode) != 0 && errno != EEXIST) {
                return -1;
            }
            *p = '/';
        }
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST) {
        return -1;
    }
    chmod(tmp, mode);
    return 0;
}

static int copy_file_0600(const char *src, const char *dst) {
    FILE *in = fopen(src, "rb");
    if (!in) {
        return -1;
    }
    FILE *out = fopen(dst, "wb");
    if (!out) {
        fclose(in);
        return -1;
    }
    char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), in)) > 0) {
        if (fwrite(buf, 1, n, out) != n) {
            fclose(in);
            fclose(out);
            return -1;
        }
    }
    fclose(in);
    fclose(out);
    chmod(dst, 0600);
    return 0;
}

static const char *find_flag(int argc, char **argv, const char *name) {
    for (int i = 2; i < argc - 1; i++) {
        if (strcmp(argv[i], name) == 0) {
            return argv[i + 1];
        }
    }
    return "";
}

static int has_flag(int argc, char **argv, const char *name) {
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], name) == 0) {
            return 1;
        }
    }
    return 0;
}

#ifndef FAIL_STATUS
static int read_fingerprint(const char *reg_path, char *out, size_t cap) {
    FILE *fh = fopen(reg_path, "rb");
    if (!fh) {
        return -1;
    }
    char buf[8192];
    size_t n = fread(buf, 1, sizeof(buf) - 1, fh);
    fclose(fh);
    buf[n] = '\0';
    const char *key = "\"fingerprint\":\"";
    char *pos = strstr(buf, key);
    if (!pos) {
        return -1;
    }
    pos += strlen(key);
    char *end = strchr(pos, '"');
    if (!end || (size_t)(end - pos) >= cap) {
        return -1;
    }
    memcpy(out, pos, (size_t)(end - pos));
    out[end - pos] = '\0';
    return 0;
}
#endif

static int cmd_enroll(int argc, char **argv) {
    const char *state_dir = find_flag(argc, argv, "--state-dir");
    const char *site = find_flag(argc, argv, "--site");
    const char *ticket = find_flag(argc, argv, "--ticket-file");
    const char *name = find_flag(argc, argv, "--name");
    if (!*state_dir || !*site || !*ticket || !*name) {
        fprintf(stderr, "enroll missing required flags\n");
        return 1;
    }
    if (access(ticket, R_OK) != 0) {
        fprintf(stderr, "ticket unreadable\n");
        return 1;
    }

    char runtime_dir[1024], key_path[2048], csr_path[2048], crt_path[2048], ext_path[2048], reg_path[2048];
    snprintf(runtime_dir, sizeof(runtime_dir), "%s/runtime", state_dir);
    if (mkdir_p(state_dir, 0700) != 0 || mkdir_p(runtime_dir, 0700) != 0) {
        fprintf(stderr, "mkdir failed\n");
        return 1;
    }
    snprintf(key_path, sizeof(key_path), "%s/identity.key", runtime_dir);
    snprintf(csr_path, sizeof(csr_path), "%s/node.csr", runtime_dir);
    snprintf(crt_path, sizeof(crt_path), "%s/node.crt", runtime_dir);
    snprintf(ext_path, sizeof(ext_path), "%s/node.ext", runtime_dir);
    snprintf(reg_path, sizeof(reg_path), "%s/registration.json", state_dir);

    char *gen_key[] = {"openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key_path, NULL};
    if (run_cmd(gen_key) != 0) {
        return 1;
    }
    chmod(key_path, 0600);

    FILE *ef = fopen(ext_path, "w");
    if (!ef) {
        return 1;
    }
    fprintf(ef, "extendedKeyUsage=clientAuth\n");
    fclose(ef);

    char *mk_csr[] = {"openssl", "req", "-new", "-key", key_path, "-subj", "/CN=nd_smoke_01", "-out", csr_path, NULL};
    if (run_cmd(mk_csr) != 0) {
        return 1;
    }

    char *sign_crt[] = {
        "openssl", "x509", "-req", "-in", csr_path,
        "-CA", "/opt/smoke-pki/cli-ca.crt", "-CAkey", "/opt/smoke-pki/cli-ca.key",
        "-CAcreateserial", "-days", "30", "-extfile", ext_path, "-out", crt_path, NULL
    };
    if (run_cmd(sign_crt) != 0) {
        return 1;
    }
    chmod(crt_path, 0600);
    unlink(csr_path);
    unlink(ext_path);

    char cmd_buf[4096];
    snprintf(cmd_buf, sizeof(cmd_buf),
             "openssl pkey -in '%s' -pubout -outform DER | sha256sum | awk '{print \"sha256:\" $1}'",
             key_path);
    char fp_buf[256];
    char *sh_argv[] = {"/bin/sh", "-c", cmd_buf, NULL};
    if (run_cmd_capture(sh_argv, fp_buf, sizeof(fp_buf)) != 0) {
        return 1;
    }
    size_t flen = strlen(fp_buf);
    while (flen > 0 && (fp_buf[flen - 1] == '\n' || fp_buf[flen - 1] == '\r' || fp_buf[flen - 1] == ' ')) {
        fp_buf[--flen] = '\0';
    }

    FILE *rf = fopen(reg_path, "wb");
    if (!rf) {
        return 1;
    }
    fprintf(rf,
            "{\"state\":\"registered\",\"site\":\"%s\",\"display_name\":\"%s\","
            "\"fingerprint\":\"%s\","
            "\"registration_snapshot\":{\"node_id\":\"nd_smoke_01\",\"cluster_id\":\"cl_smoke_01\",\"removed\":false}}\n",
            site, name, fp_buf);
    fclose(rf);
    chmod(reg_path, 0600);

    printf("{\"registration_state\":\"registered\",\"fingerprint\":\"%s\","
           "\"registration_snapshot\":{\"node_id\":\"nd_smoke_01\",\"cluster_id\":\"cl_smoke_01\",\"removed\":false}}\n",
           fp_buf);
    return 0;
}

static int cmd_bootstrap(int argc, char **argv) {
    const char *state_dir = find_flag(argc, argv, "--state-dir");
    const char *node_api_origin = find_flag(argc, argv, "--node-api-origin");
    const char *node_api_ca = find_flag(argc, argv, "--node-api-ca-file");
    const char *action_keys = find_flag(argc, argv, "--action-keys-file");
    if (!*state_dir) {
        return 1;
    }

    char enr_path[2048], napi_path[2048], napi_ca_dst[2048];
    snprintf(enr_path, sizeof(enr_path), "%s/runtime/enrollment.json", state_dir);
    FILE *ef = fopen(enr_path, "wb");
    if (!ef) {
        return 1;
    }
    fprintf(ef, "{\"node_wire\":true,\"observe_only\":false}\n");
    fclose(ef);
    chmod(enr_path, 0600);

    int node_api_saved = 0;
    if (*node_api_origin && *node_api_ca) {
        snprintf(napi_path, sizeof(napi_path), "%s/runtime/node-api.json", state_dir);
        snprintf(napi_ca_dst, sizeof(napi_ca_dst), "%s/runtime/node-api-ca.pem", state_dir);
        FILE *nf = fopen(napi_path, "wb");
        if (!nf) {
            return 1;
        }
        fprintf(nf, "{\"origin\":\"%s\"}\n", node_api_origin);
        fclose(nf);
        chmod(napi_path, 0600);
        if (copy_file_0600(node_api_ca, napi_ca_dst) != 0) {
            return 1;
        }
        node_api_saved = 1;
    }

    int foundation_pin = (*action_keys && *node_api_origin) ? 1 : 0;
    printf("{\"certificate_saved\":true,\"material_version\":%d,\"material_unavailable\":%s,"
           "\"node_api_saved\":%s,\"action_keys_saved\":%s,\"note\":\"smoke bootstrap\"}\n",
           foundation_pin ? 0 : 1,
           foundation_pin ? "true" : "false",
           node_api_saved ? "true" : "false",
           foundation_pin ? "true" : "false");
    return 0;
}

static int cmd_install_service(int argc, char **argv) {
    const char *state_dir = find_flag(argc, argv, "--state-dir");
    if (!*state_dir) {
        return 1;
    }
    FILE *uf = fopen("/etc/systemd/system/adsos4-agent.service", "wb");
    if (!uf) {
        return 1;
    }
    fprintf(uf,
            "[Unit]\n"
            "Description=AdsOS 4.1 Agent Stub (" AGENT_VERSION ")\n"
            "After=network.target\n\n"
            "[Service]\n"
            "Type=simple\n"
            "ExecStart=/usr/local/bin/adsos4-agent run --state-dir %s\n"
            "Restart=no\n\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n",
            state_dir);
    fclose(uf);
    chmod("/etc/systemd/system/adsos4-agent.service", 0644);

    char *reload_argv[] = {"systemctl", "daemon-reload", NULL};
    if (run_cmd(reload_argv) != 0) {
        return 1;
    }
    char *enable_argv[] = {"systemctl", "enable", "adsos4-agent.service", NULL};
    if (run_cmd(enable_argv) != 0) {
        return 1;
    }
    return 0;
}

static int cmd_run(int argc, char **argv) {
    const char *state_dir = find_flag(argc, argv, "--state-dir");
    if (!*state_dir) {
        return 1;
    }
    signal(SIGTERM, handle_sig);
    signal(SIGINT, handle_sig);
    while (keep_running) {
        sleep(1);
    }
    return 0;
}

static int cmd_status(int argc, char **argv) {
#ifdef FAIL_STATUS
    (void)argc;
    (void)argv;
    fprintf(stderr, "simulated post-upgrade health check failure for " AGENT_VERSION "\n");
    return 1;
#else
    const char *state_dir = find_flag(argc, argv, "--state-dir");
    if (!*state_dir) {
        return 1;
    }
    char reg_path[2048], crt_path[2048], fp[256];
    snprintf(reg_path, sizeof(reg_path), "%s/registration.json", state_dir);
    snprintf(crt_path, sizeof(crt_path), "%s/runtime/node.crt", state_dir);
    if (read_fingerprint(reg_path, fp, sizeof(fp)) != 0) {
        return 1;
    }
    int cert_present = (access(crt_path, R_OK) == 0) ? 1 : 0;
    time_t exp_ts = time(NULL) + 30 * 86400;
    struct tm exp_tm;
    gmtime_r(&exp_ts, &exp_tm);
    char exp_str[64];
    strftime(exp_str, sizeof(exp_str), "%Y-%m-%dT%H:%M:%SZ", &exp_tm);

    printf("{\"registration_state\":\"registered\","
           "\"registration_snapshot\":{\"node_id\":\"nd_smoke_01\",\"cluster_id\":\"cl_smoke_01\",\"removed\":false},"
           "\"fingerprint\":\"%s\","
           "\"agent_version\":\"%s\","
           "\"mtls_cert_present\":%s,"
           "\"cert_expires_at\":\"%s\","
           "\"nodewire_tls_hot_reload_supported\":true,"
           "\"action_keys_loaded\":true}\n",
           fp, AGENT_VERSION, cert_present ? "true" : "false", exp_str);
    return 0;
#endif
}

static int cmd_uninstall(int argc, char **argv) {
    (void)argc;
    (void)argv;
    printf("{\"uninstalled\":true}\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        return 2;
    }
    const char *sub = argv[1];
    if (strcmp(sub, "enroll") == 0) return cmd_enroll(argc, argv);
    if (strcmp(sub, "bootstrap") == 0) return cmd_bootstrap(argc, argv);
    if (strcmp(sub, "install-service") == 0) return cmd_install_service(argc, argv);
    if (strcmp(sub, "run") == 0) return cmd_run(argc, argv);
    if (strcmp(sub, "status") == 0) return cmd_status(argc, argv);
    if (strcmp(sub, "uninstall") == 0) return cmd_uninstall(argc, argv);
    (void)has_flag;
    fprintf(stderr, "unknown subcommand: %s\n", sub);
    return 2;
}
'''

IN_CONTAINER_DRIVER = r'''#!/usr/bin/env python3
"""In-container root smoke driver executed inside systemd ubuntu:24.04."""
from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

INSTALLER = "/opt/installer/adsos4_agent_install.py"
PAYLOAD_TYPE = "application/vnd.adsos4.candidate.v1+json"
STATE_DIR = "/var/lib/adsos4/agent"
BINARY_PATH = "/usr/local/bin/adsos4-agent"
UNIT_PATH = "/etc/systemd/system/adsos4-agent.service"
TRUST_PATH = "/etc/adsos4/agent/release-trust.json"
ROLLBACK_ROOT = "/var/lib/adsos4/agent-rollback"
RETAIN_ROOT = "/var/lib/adsos4/retained"


def sha256_prefixed(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def file_sha256(path: str) -> str:
    return sha256_prefixed(Path(path).read_bytes())


def run(argv: list[str], check: bool = False) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=120)
    if check and proc.returncode != 0:
        raise AssertionError(
            f"command failed ({proc.returncode}): {' '.join(argv)}\n"
            f"stdout={proc.stdout}\nstderr={proc.stderr}"
        )
    return proc


def systemctl_show() -> dict[str, str]:
    proc = run(
        ["systemctl", "show", "adsos4-agent.service", "--property=LoadState,ActiveState,MainPID"],
        check=True,
    )
    out = {}
    for line in proc.stdout.splitlines():
        k, _, v = line.partition("=")
        out[k] = v
    return out


def mk_ca(work: Path, prefix: str, cn: str) -> tuple[str, str]:
    key = str(work / f"{prefix}-ca.key")
    crt = str(work / f"{prefix}-ca.crt")
    run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key], check=True)
    run(["openssl", "req", "-x509", "-new", "-key", key, "-subj", f"/CN={cn}", "-days", "10", "-out", crt], check=True)
    return key, crt


def mk_server_cert(work: Path, ca_key: str, ca_crt: str) -> tuple[str, str]:
    key = str(work / "srv.key")
    csr = str(work / "srv.csr")
    crt = str(work / "srv.crt")
    ext = work / "srv.ext"
    ext.write_text("subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n", encoding="utf-8")
    run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key], check=True)
    run(["openssl", "req", "-new", "-key", key, "-subj", "/CN=localhost", "-out", csr], check=True)
    run(
        ["openssl", "x509", "-req", "-in", csr, "-CA", ca_crt, "-CAkey", ca_key, "-CAcreateserial", "-days", "10", "-extfile", str(ext), "-out", crt],
        check=True,
    )
    return key, crt


def mk_release_key(work: Path) -> tuple[str, str, str]:
    key = str(work / "release.pem")
    run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", key], check=True)
    der = subprocess.check_output(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"])
    spki_b64 = base64.b64encode(der).decode("ascii")
    keyid = sha256_prefixed(der)
    return key, spki_b64, keyid


def sign_dsse(key_pem: str, keyid: str, payload_text: str, tamper_sig: bool = False) -> bytes:
    payload = payload_text.encode("utf-8")
    pae = b"DSSEv1 " + str(len(PAYLOAD_TYPE)).encode() + b" " + PAYLOAD_TYPE.encode() + b" " + str(len(payload)).encode() + b" " + payload
    with tempfile.TemporaryDirectory(prefix="dsse-sign-") as td:
        mp = Path(td) / "msg"
        sp = Path(td) / "sig"
        mp.write_bytes(pae)
        run(["openssl", "pkeyutl", "-sign", "-inkey", key_pem, "-rawin", "-in", str(mp), "-out", str(sp)], check=True)
        sig = bytearray(sp.read_bytes())
    if tamper_sig:
        sig[7] ^= 0x01
    env = {
        "payload": base64.b64encode(payload).decode("ascii"),
        "payloadType": PAYLOAD_TYPE,
        "signatures": [{"keyid": keyid, "sig": base64.b64encode(bytes(sig)).decode("ascii")}],
    }
    return json.dumps(env, separators=(",", ":")).encode("utf-8")


def build_candidate_bundle(
    *,
    bin_bytes: bytes,
    version: str,
    serial: int,
    key_pem: str,
    spki_b64: str,
    keyid: str,
    tamper_sig: bool = False,
    tamper_bin: bool = False,
    tamper_policy: bool = False,
) -> dict:
    now = datetime.now(timezone.utc)
    issued = (now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    expires = (now + timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    bin_sha = sha256_prefixed(bin_bytes)
    commit = "b" * 40
    files_json = f'{{"path":"bin/adsos4-agent","size":{len(bin_bytes)},"mode":493,"sha256":"{bin_sha}"}}'
    base = (
        f'{{"format":"adsos4.candidate.v1","module":"cluster-agent","application":"cluster-agent",'
        f'"version":"{version}","os":"linux","arch":"amd64","environment":"development",'
        f'"source_commit":"{commit}","source_dirty":false,"serial":{serial},'
        f'"issued_at":"{issued}","expires_at":"{expires}","files":[{files_json}]}}'
    )
    digest = "sha256:" + hashlib.sha256(b"adsos4-candidate-v1\x00" + base.encode("utf-8")).hexdigest()
    manifest_text = base[:-1] + f',"module_digest":"{digest}"}}'

    pinned_policy = {
        "version": 1,
        "module": "cluster-agent",
        "application": "cluster-agent",
        "release_version": version,
        "os": "linux",
        "arch": "amd64",
        "environment": "development",
        "expected_digest": digest,
        "min_serial": serial,
        "threshold": 1,
        "public_keys_spki_base64": [spki_b64],
        "max_total_bytes": 64 << 20,
    }
    wire_policy = dict(pinned_policy)
    if tamper_policy:
        wire_policy["min_serial"] = serial + 1

    served_bin = bytearray(bin_bytes)
    if tamper_bin:
        served_bin[len(served_bin) // 2] ^= 0xFF

    envelope_bytes = sign_dsse(key_pem, keyid, manifest_text, tamper_sig=tamper_sig)
    return {
        "pinned_policy": pinned_policy,
        "wire_policy_bytes": json.dumps(wire_policy, separators=(",", ":")).encode("utf-8"),
        "envelope_bytes": envelope_bytes,
        "binary_bytes": bytes(served_bin),
        "expected_sha256": bin_sha,
    }


def start_https_server(routes: dict[str, tuple[int, str, bytes]], srv_crt: str, srv_key: str, cli_ca_crt: str | None = None):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            path = urlsplit(self.path).path
            entry = routes.get(self.path) or routes.get(path)
            if entry is None:
                body = b'{"error":"not_found"}'
                self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            status, ctype, body = entry
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):
            return

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=srv_crt, keyfile=srv_key)
    if cli_ca_crt:
        ctx.load_verify_locations(cafile=cli_ca_crt)
        ctx.verify_mode = ssl.CERT_REQUIRED
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port, thread


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="adsos4-smoke-work-"))
    os.chmod(work, 0o700)
    dist_server = None
    mtls_server = None
    try:
        # Ensure clean starting state
        for p in (STATE_DIR, ROLLBACK_ROOT, RETAIN_ROOT, "/etc/adsos4", UNIT_PATH, BINARY_PATH):
            if os.path.lexists(p):
                if os.path.isdir(p) and not os.path.islink(p):
                    shutil.rmtree(p)
                else:
                    os.unlink(p)

        # Wait for systemd to finish booting
        run(["systemctl", "is-system-running", "--wait"], check=False)

        # Prepare PKI
        srv_ca_key, srv_ca_crt = mk_ca(work, "srv", "smoke-srv-ca")
        _, wrong_ca_crt = mk_ca(work, "wrong", "smoke-wrong-ca")
        cli_ca_key, cli_ca_crt = mk_ca(work, "cli", "smoke-cli-ca")
        srv_key, srv_crt = mk_server_cert(work, srv_ca_key, srv_ca_crt)

        pki_dir = Path("/opt/smoke-pki")
        pki_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(cli_ca_crt, pki_dir / "cli-ca.crt")
        shutil.copy2(cli_ca_key, pki_dir / "cli-ca.key")

        rel_key, spki_b64, keyid = mk_release_key(work)
        act_key = work / "action-key.pem"
        run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(work / "act-priv.pem")], check=True)
        run(["openssl", "pkey", "-in", str(work / "act-priv.pem"), "-pubout", "-out", str(act_key)], check=True)

        ticket_file = work / "ticket"
        ticket_file.write_text("smoke-ticket-0001\n", encoding="ascii")
        os.chmod(ticket_file, 0o600)

        v1_bytes = Path("/opt/stub-agents/adsos4-agent-v1").read_bytes()
        v2_bytes = Path("/opt/stub-agents/adsos4-agent-v2").read_bytes()
        bad_bytes = Path("/opt/stub-agents/adsos4-agent-bad").read_bytes()

        b_v1 = build_candidate_bundle(bin_bytes=v1_bytes, version="4.1.1", serial=1, key_pem=rel_key, spki_b64=spki_b64, keyid=keyid)
        b_bad_sig = build_candidate_bundle(bin_bytes=v1_bytes, version="4.1.1", serial=2, key_pem=rel_key, spki_b64=spki_b64, keyid=keyid, tamper_sig=True)
        b_bad_bin = build_candidate_bundle(bin_bytes=v1_bytes, version="4.1.1", serial=3, key_pem=rel_key, spki_b64=spki_b64, keyid=keyid, tamper_bin=True)
        b_bad_pol = build_candidate_bundle(bin_bytes=v1_bytes, version="4.1.1", serial=4, key_pem=rel_key, spki_b64=spki_b64, keyid=keyid, tamper_policy=True)
        b_rollback = build_candidate_bundle(bin_bytes=bad_bytes, version="4.1.3", serial=5, key_pem=rel_key, spki_b64=spki_b64, keyid=keyid)
        b_v2 = build_candidate_bundle(bin_bytes=v2_bytes, version="4.1.2", serial=6, key_pem=rel_key, spki_b64=spki_b64, keyid=keyid)

        dist_routes = {
            "/dist/v1/policy.json": (200, "application/json", b_v1["wire_policy_bytes"]),
            "/dist/v1/candidate/candidate.dsse.json": (200, "application/json", b_v1["envelope_bytes"]),
            "/dist/v1/candidate/bin/adsos4-agent": (200, "application/octet-stream", b_v1["binary_bytes"]),
            "/dist/bad-sig/policy.json": (200, "application/json", b_bad_sig["wire_policy_bytes"]),
            "/dist/bad-sig/candidate/candidate.dsse.json": (200, "application/json", b_bad_sig["envelope_bytes"]),
            "/dist/bad-sig/candidate/bin/adsos4-agent": (200, "application/octet-stream", b_bad_sig["binary_bytes"]),
            "/dist/bad-bin/policy.json": (200, "application/json", b_bad_bin["wire_policy_bytes"]),
            "/dist/bad-bin/candidate/candidate.dsse.json": (200, "application/json", b_bad_bin["envelope_bytes"]),
            "/dist/bad-bin/candidate/bin/adsos4-agent": (200, "application/octet-stream", b_bad_bin["binary_bytes"]),
            "/dist/bad-pol/policy.json": (200, "application/json", b_bad_pol["wire_policy_bytes"]),
            "/dist/bad-pol/candidate/candidate.dsse.json": (200, "application/json", b_bad_pol["envelope_bytes"]),
            "/dist/bad-pol/candidate/bin/adsos4-agent": (200, "application/octet-stream", b_bad_pol["binary_bytes"]),
            "/dist/rollback/policy.json": (200, "application/json", b_rollback["wire_policy_bytes"]),
            "/dist/rollback/candidate/candidate.dsse.json": (200, "application/json", b_rollback["envelope_bytes"]),
            "/dist/rollback/candidate/bin/adsos4-agent": (200, "application/octet-stream", b_rollback["binary_bytes"]),
        }
        dist_server, dist_port, dist_thread = start_https_server(dist_routes, srv_crt, srv_key)

        v2_manifest_doc = {
            "policy": json.loads(b_v2["wire_policy_bytes"].decode("utf-8")),
            "envelope": json.loads(b_v2["envelope_bytes"].decode("utf-8")),
            "artifact_url": "/api/v1/node/agent-upgrade/artifact/4.1.2",
        }
        mtls_routes = {
            "/api/v1/node/agent-upgrade/manifest?version=4.1.2": (
                200,
                "application/json",
                json.dumps(v2_manifest_doc, separators=(",", ":")).encode("utf-8"),
            ),
            "/api/v1/node/agent-upgrade/artifact/4.1.2": (
                200,
                "application/octet-stream",
                b_v2["binary_bytes"],
            ),
        }
        mtls_server, mtls_port, mtls_thread = start_https_server(mtls_routes, srv_crt, srv_key, cli_ca_crt=cli_ca_crt)

        def write_policy(name: str, doc: dict) -> str:
            p = work / f"{name}.json"
            p.write_text(json.dumps(doc, indent=2), encoding="utf-8")
            return str(p)

        p_v1 = write_policy("v1-policy", b_v1["pinned_policy"])
        p_bad_sig = write_policy("bad-sig-policy", b_bad_sig["pinned_policy"])
        p_bad_bin = write_policy("bad-bin-policy", b_bad_bin["pinned_policy"])
        p_bad_pol = write_policy("bad-pol-policy", b_bad_pol["pinned_policy"])
        p_rollback = write_policy("rollback-policy", b_rollback["pinned_policy"])

        scenarios = {}

        # ------------------------------------------------------------------
        # Scenario 1: systemd install & /proc/<pid>/exe + SHA-256 verification
        # ------------------------------------------------------------------
        dl_s1 = str(work / "dl-s1")
        s1_proc = run(
            [
                sys.executable, INSTALLER, "install",
                "--policy", p_v1,
                "--distribution-url", f"https://127.0.0.1:{dist_port}/dist/v1",
                "--layout", "object",
                "--dist-ca-file", srv_ca_crt,
                "--site", f"https://127.0.0.1:{dist_port}",
                "--ca-file", srv_ca_crt,
                "--ticket-file", str(ticket_file),
                "--name", "smoke-node-01",
                "--node-api-origin", f"https://127.0.0.1:{mtls_port}",
                "--node-api-ca-file", srv_ca_crt,
                "--action-keys-file", str(act_key),
                "--download-root", dl_s1,
            ],
            check=True,
        )
        s1_report = json.loads(s1_proc.stdout)
        assert s1_report["installed"] is True and s1_report["ready"] is True, s1_report
        assert run(["systemctl", "is-active", "adsos4-agent.service"], check=True).stdout.strip() == "active"
        svc1 = systemctl_show()
        v1_pid = int(svc1["MainPID"])
        assert v1_pid > 0, svc1
        v1_exe_link = os.readlink(f"/proc/{v1_pid}/exe")
        assert v1_exe_link == BINARY_PATH, v1_exe_link
        v1_proc_sha = file_sha256(f"/proc/{v1_pid}/exe")
        v1_disk_sha = file_sha256(BINARY_PATH)
        assert v1_proc_sha == b_v1["expected_sha256"] == v1_disk_sha
        assert Path(TRUST_PATH).is_file() and Path(UNIT_PATH).is_file()
        scenarios["1_systemd_install_proc_identity"] = {
            "passed": True,
            "pid": v1_pid,
            "proc_exe": v1_exe_link,
            "sha256": v1_proc_sha,
            "ready": s1_report["ready"],
        }

        # ------------------------------------------------------------------
        # Scenario 2: DSSE signature / binary byte / policy mismatch REFUSED
        # ------------------------------------------------------------------
        neg_results = {}
        for label, pol_path, sub in (
            ("tampered_dsse_sig", p_bad_sig, "bad-sig"),
            ("tampered_binary_bytes", p_bad_bin, "bad-bin"),
            ("policy_mismatch", p_bad_pol, "bad-pol"),
        ):
            dl_neg = str(work / f"dl-{label}")
            proc = run(
                [
                    sys.executable, INSTALLER, "upgrade",
                    "--policy", pol_path,
                    "--distribution-url", f"https://127.0.0.1:{dist_port}/dist/{sub}",
                    "--layout", "object",
                    "--dist-ca-file", srv_ca_crt,
                    "--download-root", dl_neg,
                ]
            )
            assert proc.returncode == 2, f"{label}: expected exit 2, got {proc.returncode}: {proc.stderr}"
            assert "REFUSED:" in proc.stderr, f"{label}: missing REFUSED in stderr: {proc.stderr}"
            neg_results[label] = {"exit_code": proc.returncode, "stderr": proc.stderr.strip().splitlines()[-1]}

        svc_after_s2 = systemctl_show()
        assert int(svc_after_s2["MainPID"]) == v1_pid, (svc_after_s2, v1_pid)
        assert file_sha256(BINARY_PATH) == b_v1["expected_sha256"]
        assert file_sha256(f"/proc/{v1_pid}/exe") == b_v1["expected_sha256"]
        scenarios["2_dsse_binary_policy_tamper_refused"] = {
            "passed": True,
            "live_pid_unchanged": v1_pid,
            "binary_sha256_unchanged": b_v1["expected_sha256"],
            "cases": neg_results,
        }

        # ------------------------------------------------------------------
        # Scenario 3a: --layout node-mtls untrusted-CA negative (v1 intact)
        # ------------------------------------------------------------------
        dl_mtls_neg = str(work / "dl-mtls-neg")
        mtls_neg = run(
            [
                sys.executable, INSTALLER, "upgrade",
                "--version", "4.1.2",
                "--layout", "node-mtls",
                "--node-api-origin", f"https://127.0.0.1:{mtls_port}",
                "--dist-ca-file", wrong_ca_crt,
                "--download-root", dl_mtls_neg,
            ]
        )
        assert mtls_neg.returncode == 2, f"mtls untrusted CA expected exit 2, got {mtls_neg.returncode}: {mtls_neg.stderr}"
        assert "REFUSED:" in mtls_neg.stderr
        assert int(systemctl_show()["MainPID"]) == v1_pid
        assert file_sha256(BINARY_PATH) == b_v1["expected_sha256"]

        # ------------------------------------------------------------------
        # Scenario 4: AGT-03 automatic rollback on failing signed candidate
        # ------------------------------------------------------------------
        dl_rb = str(work / "dl-rollback")
        rb_proc = run(
            [
                sys.executable, INSTALLER, "upgrade",
                "--policy", p_rollback,
                "--distribution-url", f"https://127.0.0.1:{dist_port}/dist/rollback",
                "--layout", "object",
                "--dist-ca-file", srv_ca_crt,
                "--rollback-root", ROLLBACK_ROOT,
                "--download-root", dl_rb,
            ]
        )
        assert rb_proc.returncode == 2, f"rollback expected exit 2, got {rb_proc.returncode}: {rb_proc.stderr}"
        assert "automatic rollback restored=True" in rb_proc.stderr, rb_proc.stderr
        assert run(["systemctl", "is-active", "adsos4-agent.service"], check=True).stdout.strip() == "active"
        svc_after_rb = systemctl_show()
        rb_pid = int(svc_after_rb["MainPID"])
        assert rb_pid > 0, svc_after_rb
        assert file_sha256(BINARY_PATH) == b_v1["expected_sha256"]
        assert file_sha256(f"/proc/{rb_pid}/exe") == b_v1["expected_sha256"]
        rb_status = json.loads(run([BINARY_PATH, "status", "--state-dir", STATE_DIR], check=True).stdout)
        assert rb_status["agent_version"] == "4.1.1", rb_status
        scenarios["4_agt03_automatic_rollback"] = {
            "passed": True,
            "exit_code": rb_proc.returncode,
            "restored_pid": rb_pid,
            "restored_version": rb_status["agent_version"],
            "restored_sha256": b_v1["expected_sha256"],
        }

        # ------------------------------------------------------------------
        # Scenario 3b: --layout node-mtls positive upgrade to v2 (systemctl restart)
        # ------------------------------------------------------------------
        dl_mtls_pos = str(work / "dl-mtls-pos")
        mtls_pos = run(
            [
                sys.executable, INSTALLER, "upgrade",
                "--version", "4.1.2",
                "--layout", "node-mtls",
                "--node-api-origin", f"https://127.0.0.1:{mtls_port}",
                "--dist-ca-file", srv_ca_crt,
                "--download-root", dl_mtls_pos,
            ],
            check=True,
        )
        mtls_report = json.loads(mtls_pos.stdout)
        assert mtls_report["upgraded"] is True and mtls_report["ready"] is True, mtls_report
        assert mtls_report["agent_version"] == "4.1.2", mtls_report
        assert run(["systemctl", "is-active", "adsos4-agent.service"], check=True).stdout.strip() == "active"
        svc_v2 = systemctl_show()
        v2_pid = int(svc_v2["MainPID"])
        assert v2_pid > 0 and v2_pid != rb_pid, (v2_pid, rb_pid)
        assert os.readlink(f"/proc/{v2_pid}/exe") == BINARY_PATH
        assert file_sha256(f"/proc/{v2_pid}/exe") == b_v2["expected_sha256"]
        assert file_sha256(BINARY_PATH) == b_v2["expected_sha256"]
        scenarios["3_node_mtls_positive_and_untrusted_ca"] = {
            "passed": True,
            "negative_exit_code": mtls_neg.returncode,
            "v1_pid_intact_on_negative": v1_pid,
            "v2_pid": v2_pid,
            "v2_version": mtls_report["agent_version"],
            "v2_sha256": b_v2["expected_sha256"],
        }

        # ------------------------------------------------------------------
        # Scenario 5: uninstall --purge-state --retain-root + overlap/symlink refusal
        # ------------------------------------------------------------------
        Path(RETAIN_ROOT).mkdir(parents=True, exist_ok=True)
        sentinel = Path(RETAIN_ROOT) / "sentinel.dat"
        sentinel_bytes = b"adsos41-retained-ledger-payload-\x00\x01\x02\xfe\xff-immutable\n"
        sentinel.write_bytes(sentinel_bytes)
        sentinel_sha = sha256_prefixed(sentinel_bytes)

        nested_overlap = f"{STATE_DIR}/nested-retain"
        Path(nested_overlap).mkdir(parents=True, exist_ok=True)
        overlap_proc = run(
            [
                sys.executable, INSTALLER, "uninstall",
                "--purge-state",
                "--retain-root", nested_overlap,
            ]
        )
        assert overlap_proc.returncode == 2 and "REFUSED:" in overlap_proc.stderr, overlap_proc.stderr

        symlink_retain = "/var/lib/adsos4/retained-symlink"
        if os.path.lexists(symlink_retain):
            os.unlink(symlink_retain)
        os.symlink(nested_overlap, symlink_retain)
        sym_proc = run(
            [
                sys.executable, INSTALLER, "uninstall",
                "--purge-state",
                "--retain-root", symlink_retain,
            ]
        )
        assert sym_proc.returncode == 2 and "REFUSED:" in sym_proc.stderr, sym_proc.stderr
        os.unlink(symlink_retain)

        uninst_proc = run(
            [
                sys.executable, INSTALLER, "uninstall",
                "--purge-state",
                "--retain-root", RETAIN_ROOT,
            ],
            check=True,
        )
        uninst_report = json.loads(uninst_proc.stdout)
        assert uninst_report["uninstalled"] is True, uninst_report
        assert uninst_report["retain_root_preserved"] is True, uninst_report
        assert uninst_report["steps"]["purge_state"]["removed"] is True, uninst_report
        active_after = run(["systemctl", "is-active", "adsos4-agent.service"]).stdout.strip()
        assert active_after != "active", active_after
        for removed in (STATE_DIR, BINARY_PATH, UNIT_PATH, TRUST_PATH):
            assert not os.path.lexists(removed), f"expected removed: {removed}"
        assert sentinel.is_file()
        assert sentinel.read_bytes() == sentinel_bytes
        scenarios["5_uninstall_purge_retain_root_and_refusals"] = {
            "passed": True,
            "overlap_refusal_exit": overlap_proc.returncode,
            "symlink_refusal_exit": sym_proc.returncode,
            "post_uninstall_service_state": active_after,
            "retained_file_sha256": file_sha256(str(sentinel)),
            "retained_bytes_match": True,
        }

        print(json.dumps({"ok": True, "scenarios": scenarios}, indent=2, sort_keys=True))
        return 0
    finally:
        if dist_server is not None:
            dist_server.shutdown()
            dist_server.server_close()
        if mtls_server is not None:
            mtls_server.shutdown()
            mtls_server.server_close()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
'''


def build_dockerfile() -> str:
    return textwrap.dedent(
        """\
        FROM ubuntu:24.04 AS builder
        RUN apt-get update -qq && \\
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends gcc libc6-dev && \\
            rm -rf /var/lib/apt/lists/*
        WORKDIR /src
        COPY stub_agent.c /src/stub_agent.c
        RUN mkdir -p /opt/stub-agents && \\
            gcc -O2 -Wall -Wextra -Werror -DAGENT_VERSION='\"4.1.1\"' /src/stub_agent.c -o /opt/stub-agents/adsos4-agent-v1 && \\
            gcc -O2 -Wall -Wextra -Werror -DAGENT_VERSION='\"4.1.2\"' /src/stub_agent.c -o /opt/stub-agents/adsos4-agent-v2 && \\
            gcc -O2 -Wall -Wextra -Werror -DAGENT_VERSION='\"4.1.3\"' -DFAIL_STATUS=1 /src/stub_agent.c -o /opt/stub-agents/adsos4-agent-bad

        FROM ubuntu:24.04
        ENV container=docker
        RUN apt-get update -qq && \\
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \\
                systemd systemd-sysv python3 openssl ca-certificates && \\
            rm -rf /var/lib/apt/lists/*
        COPY --from=builder /opt/stub-agents /opt/stub-agents
        COPY adsos4_agent_install.py /opt/installer/adsos4_agent_install.py
        COPY in_container_smoke.py /opt/installer/in_container_smoke.py
        RUN chmod 0755 /opt/stub-agents/* /opt/installer/adsos4_agent_install.py /opt/installer/in_container_smoke.py
        STOPSIGNAL SIGRTMIN+3
        CMD ["/sbin/init"]
        """
    )


def _run(cmd: list[str], *, check: bool = True, timeout: int = 300) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(cmd)}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc


def run_smoke(image_tag: str, keep_image: bool, json_out: Path | None) -> dict:
    if not INSTALLER_PATH.is_file():
        raise RuntimeError(f"missing installer: {INSTALLER_PATH}")
    _run(["docker", "info"], timeout=15)

    suffix = f"{os.getpid()}-{int(time.time())}"
    container_name = f"adsos41-systemd-smoke-{suffix}"
    build_dir = Path(tempfile.mkdtemp(prefix="adsos4-systemd-ctx-"))
    try:
        (build_dir / "Dockerfile").write_text(build_dockerfile(), encoding="utf-8")
        (build_dir / "stub_agent.c").write_text(STUB_AGENT_C, encoding="utf-8")
        (build_dir / "in_container_smoke.py").write_text(IN_CONTAINER_DRIVER, encoding="utf-8")
        shutil.copy2(INSTALLER_PATH, build_dir / "adsos4_agent_install.py")

        _run(["docker", "build", "-t", image_tag, str(build_dir)], timeout=600)

        cgroup_ver = _run(["docker", "info", "--format", "{{.CgroupVersion}}"], check=False, timeout=15).stdout.strip()
        cgroup_flags = ["-v", "/sys/fs/cgroup:/sys/fs/cgroup:rw"]
        if cgroup_ver == "2":
            cgroup_flags = ["--cgroupns=host", *cgroup_flags]
        _run(
            [
                "docker", "run", "-d", "--rm",
                "--name", container_name,
                "--privileged",
                *cgroup_flags,
                "--tmpfs", "/run",
                "--tmpfs", "/run/lock",
                image_tag,
            ],
            timeout=60,
        )

        # Wait up to 30s for PID 1 systemd to accept systemctl commands
        deadline = time.monotonic() + 30.0
        while True:
            probe = _run(["docker", "exec", container_name, "systemctl", "is-system-running"], check=False, timeout=15)
            state = probe.stdout.strip()
            if state in ("running", "degraded", "starting") and probe.returncode in (0, 1):
                if state in ("running", "degraded"):
                    break
            if time.monotonic() >= deadline:
                raise RuntimeError(f"systemd in container {container_name} did not become ready: rc={probe.returncode} out={probe.stdout!r} err={probe.stderr!r}")
            time.sleep(0.5)

        exec_proc = _run(["docker", "exec", container_name, "python3", "/opt/installer/in_container_smoke.py"], check=False, timeout=180)
        if exec_proc.returncode != 0:
            raise RuntimeError(
                f"in-container smoke failed (exit {exec_proc.returncode}):\n"
                f"stdout:\n{exec_proc.stdout}\nstderr:\n{exec_proc.stderr}"
            )
        report = json.loads(exec_proc.stdout)
        if json_out is not None:
            json_out.parent.mkdir(parents=True, exist_ok=True)
            json_out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return report
    finally:
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, text=True)
        shutil.rmtree(build_dir, ignore_errors=True)
        if not keep_image:
            subprocess.run(["docker", "rmi", "-f", image_tag], capture_output=True, text=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image-tag", default=DEFAULT_IMAGE_TAG)
    parser.add_argument("--keep-image", action="store_true", help="Retain built Docker image after run")
    parser.add_argument("--json-out", type=Path, default=None, help="Optional path to write JSON smoke report")
    args = parser.parse_args(argv)

    report = run_smoke(args.image_tag, args.keep_image, args.json_out)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
