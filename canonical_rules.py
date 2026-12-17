"""CertiAudit C1 — canonical rule compiler (v2, clean architecture).

Deterministic three-valued predicates over K8s manifests. No AI/LLM.
Every scanner heuristic that we compile is made EXPLICIT as code.

Verdicts: VIOLATING / COMPLIANT / INSUFFICIENT_EVIDENCE
"""
import re
import os
import json
import yaml

# E26: repaired-rule variant switch. Default False reproduces the original
# (published) behaviour exactly; e26_repaired.py sets it to True to obtain the
# repaired predicates for the dual-version sensitivity analysis.
REPAIRED = False

# Known runtime-socket mount points whose hostPath directory mounts expose the
# container runtime API just like a .sock file does (E17 mechanism: the
# original predicate only matched a ".sock" suffix).
SOCKET_DIR_PREFIXES = ("/var/run/docker", "/run/docker", "/var/run/containerd",
                       "/run/containerd", "/var/run/crio", "/run/crio")

WORKLOAD_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "ReplicaSet", "ReplicationController"}

DANGEROUS_CAPS = {"NET_ADMIN", "SYS_ADMIN", "NET_RAW", "SYS_PTRACE", "SYS_BOOT", "SYS_MODULE", "SYS_TIME", "DAC_READ_SEARCH", "DAC_OVERRIDE", "AUDIT_WRITE", "MKNOD", "CHOWN", "SETUID", "SETGID", "KILL", "AUDIT_CONTROL", "BLOCK_SUSPEND", "IPC_LOCK", "IPC_OWNER", "LEASE", "LINUX_IMMUTABLE", "MAC_ADMIN", "MAC_OVERRIDE", "NET_BROADCAST", "SETPCAP", "SYSLOG", "SYS_CHROOT", "SYS_NICE", "SYS_PACCT", "SYS_RAWIO", "SYS_RESOURCE", "SYS_TTY_CONFIG", "WAKE_ALARM"}
CRED_PATTERNS = re.compile(r"(?i)(password|passwd|pword|passw|pwd|secret|api[-_]?key|apikey|access[-_]?key|auth[-_]?token|private[-_]?key|client[-_]?secret|credential|bearer|jwt|(^|[^a-z])key($|[^a-z]))")
CRED_VALUES = re.compile(r"(?i)(-----BEGIN [A-Z ]*(PRIVATE KEY|CERTIFICATE)-----|PRIVATE[ _]KEY|AKIA[0-9A-Z]{16}|xox[baprs]-|ghp_[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9_.-]{5,}|JWT|Bearer[ _]|(^|[^a-z])_key_|BEGIN RSA)")


# ------------------------------------------------------------------ parsing
def load_docs(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            text = f.read()
    except Exception:
        return []
    docs = []
    try:
        for d in yaml.safe_load_all(text):
            if isinstance(d, dict):
                docs.append(d)
    except Exception:
        for seg in re.split(r"\n---\s*\n", text):
            try:
                d = yaml.safe_load(seg)
                if isinstance(d, dict):
                    docs.append(d)
            except Exception:
                pass
    return docs


def pod_specs(docs):
    for d in docs:
        if not isinstance(d, dict):
            continue
        kind = d.get("kind", "")
        md = d.get("metadata", {}) or {}
        spec = d.get("spec", {}) or {}
        if kind == "Pod":
            yield kind, md.get("name", ""), md.get("namespace", ""), md, spec
        elif kind == "CronJob":
            ps = (((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec") or {}
            yield kind, md.get("name", ""), md.get("namespace", ""), md, ps
        elif kind in ("Deployment", "StatefulSet", "DaemonSet", "Job", "ReplicaSet", "ReplicationController"):
            ps = (((spec.get("template") or {}).get("spec")) or {})
            yield kind, md.get("name", ""), md.get("namespace", ""), md, ps


def containers(ps):
    for c in ps.get("initContainers") or []:
        yield "init", c
    for c in ps.get("containers") or []:
        yield "main", c
    for c in ps.get("ephemeralContainers") or []:
        yield "ephemeral", c


def _bool(v):
    return v is True or (isinstance(v, str) and v.lower() == "true")


def cmdline_of(c):
    return [str(x) for x in (c.get("command") or []) + (c.get("args") or [])]


def flag_values(cmdline, flag):
    vals = []
    for a in cmdline:
        if a.startswith(flag + "="):
            vals.append(a[len(flag) + 1:])
        elif a == flag:
            vals.append(None)  # bare flag
    return vals


def binary_names(cmdline):
    out = set()
    for a in cmdline:
        out.add(a)
        if "/" in a:
            out.add(a.rsplit("/", 1)[-1])
    return out


class ComponentPods:
    """All containers of pods matching component label or binary name."""

    def __init__(self, docs, components):
        self.hits = []  # (pod, container, cmdline)
        comps = set(components)
        for d in docs:
            if d.get("kind") != "Pod":
                continue
            labels = ((d.get("metadata") or {}).get("labels") or {})
            comp_label = labels.get("component", "")
            for role, c in containers(d.get("spec") or {}):
                cl = cmdline_of(c)
                if comp_label in comps or binary_names(cl) & comps:
                    self.hits.append((d, c, cl))

    @property
    def found(self):
        return bool(self.hits)


# ------------------------------------------------------------------ rule base
CONTROL_PLANE_COMPONENTS = {"kube-apiserver", "kube-controller-manager", "kube-scheduler",
                            "etcd", "kube-proxy"}


def _is_controlplane_pod(md, ps):
    """kubeadm-style static control-plane pods legitimately omit workload
    hardening fields; workload rules must not adjudicate them."""
    labels = (md or {}).get("labels") or {}
    if labels.get("component") in CONTROL_PLANE_COMPONENTS or labels.get("tier") == "control-plane":
        return True
    for role, c in containers(ps):
        if binary_names(cmdline_of(c)) & CONTROL_PLANE_COMPONENTS:
            return True
    return False


class Rule:
    def __init__(self, rid, name, category, dirs, scope, check):
        self.id, self.name, self.category, self.dirs, self.scope, self.check = rid, name, category, dirs, scope, check


def workload_rule(rid, name, category, dirs, pod_pred=None, container_pred=None):
    def check(docs, path):
        applicable = False
        for kind, nm, ns, md, ps in pod_specs(docs):
            if _is_controlplane_pod(md, ps):
                continue
            if container_pred is not None:
                for role, c in containers(ps):
                    applicable = True
                    if container_pred(ps, c):
                        return "VIOLATING"
            if pod_pred is not None:
                applicable = True
                if pod_pred(ps, md):
                    return "VIOLATING"
        if not applicable:
            return "INSUFFICIENT_EVIDENCE"
        return "COMPLIANT"
    return Rule(rid, name, category, dirs, "static", check)


def object_rule(rid, name, category, dirs, kinds, obj_pred):
    """Predicate over standalone objects (PSP, ServiceAccount, ...)."""
    def check(docs, path):
        applicable = False
        for d in docs:
            if d.get("kind") in kinds:
                applicable = True
                if obj_pred(d):
                    return "VIOLATING"
        if not applicable:
            return "INSUFFICIENT_EVIDENCE"
        return "COMPLIANT"
    return Rule(rid, name, category, dirs, "static", check)


def cp_flag_rule(rid, name, category, dirs, components, flag, mode, expect=None):
    """Control-plane flag rule over static pod specs.

    mode: 'present' | 'absent' | 'equals' | 'not_equals' | 'contains' | 'not_contains' | 'key_true'
    expect: value for the mode.
    """
    def check(docs, path):
        pods = ComponentPods(docs, components)
        if not pods.found:
            return "INSUFFICIENT_EVIDENCE"
        if mode == "appropriate":
            # "set as appropriate" controls are not mechanically decidable
            # from a single file: any value may be legitimate for the cluster.
            return "INSUFFICIENT_EVIDENCE"
        for _, c, cl in pods.hits:
            vals = flag_values(cl, flag)
            if mode == "present":
                ok = bool(vals)
                if REPAIRED and flag in ("--audit-log-maxage", "--audit-log-maxbackup", "--audit-log-maxsize"):
                    # CIS pre-condition: the retention flags only take effect
                    # when the audit log pipeline itself is enabled
                    # (--audit-log-path set). Original predicate ignored the
                    # pre-condition (E17 mechanism: presence-only compilation).
                    if not flag_values(cl, "--audit-log-path"):
                        return "VIOLATING"
                    if flag == "--audit-log-maxage":
                        # value-aware: CIS 1.1.15 requires >= 30 days
                        ok = bool(vals) and all(v is not None and str(v).isdigit() and int(v) >= 30 for v in vals)
                    elif flag == "--audit-log-maxbackup":
                        ok = bool(vals) and all(v is not None and str(v).isdigit() and int(v) >= 10 for v in vals)
                    elif flag == "--audit-log-maxsize":
                        ok = bool(vals) and all(v is not None and str(v).isdigit() and int(v) >= 100 for v in vals)
            elif mode == "absent":
                ok = not vals
            elif mode == "equals":
                ok = bool(vals) and all(v == expect for v in vals if v is not None)
            elif mode == "equals_or_absent":
                # flag removed in recent Kubernetes releases: absence is the
                # secure default, only an explicit non-conforming value violates
                ok = (not vals) or all(v == expect for v in vals if v is not None)
            elif mode == "not_equals":
                ok = all(v != expect for v in vals if v is not None) if vals else True
            elif mode == "contains":
                ok = bool(vals) and any(expect in (v or "") for v in vals)
            elif mode == "not_contains":
                ok = all(expect not in (v or "") for v in vals) if vals else True
            elif mode == "endswith":
                ok = bool(vals) and any(str(v).endswith(expect) for v in vals if v is not None)
            elif mode == "key_true":
                ok = bool(vals) and any(re.search(r"(^|,)%s=([^,]*)" % re.escape(expect or ""), v or "") and re.search(r"(^|,)%s=(true|True)" % re.escape(expect or ""), v or "") for v in vals)
            else:
                ok = False
            if not ok:
                return "VIOLATING"
        return "COMPLIANT"
    return Rule(rid, name, category, dirs, "static", check)


def plugin_rule(rid, name, category, dirs, plugin, must_enable=True):
    def check(docs, path):
        pods = ComponentPods(docs, {"kube-apiserver"})
        if not pods.found:
            return "INSUFFICIENT_EVIDENCE"
        enabled_sets = []
        for _, c, cl in pods.hits:
            vals = flag_values(cl, "--enable-admission-plugins")
            plugins = set()
            for v in vals:
                for part in (v or "").split(","):
                    if part.strip():
                        plugins.add(part.strip())
            enabled_sets.append(plugins)
        if must_enable:
            for plugins in enabled_sets:
                if plugin not in plugins:
                    return "VIOLATING"
            return "COMPLIANT"
        else:
            for plugins in enabled_sets:
                if plugin in plugins:
                    return "VIOLATING"
            return "COMPLIANT"
    return Rule(rid, name, category, dirs, "static", check)


# ------------------------------------------------------------------ registry
def build_rules():
    rules = []

    # ============ workload securityContext family ============
    rules.append(workload_rule("privileged", "privileged container", "isolation",
        ["psp-deny-privileged-container"],
        container_pred=lambda ps, c: _bool((c.get("securityContext") or {}).get("privileged"))))
    rules.append(workload_rule("host_pid", "hostPID", "isolation", ["host-pid-privileges"],
        pod_pred=lambda ps, md: _bool(ps.get("hostPID"))))
    rules.append(workload_rule("host_ipc", "hostIPC", "isolation", ["host-ipc-privileges"],
        pod_pred=lambda ps, md: _bool(ps.get("hostIPC"))))
    rules.append(workload_rule("host_network", "hostNetwork", "isolation", ["host-network-access"],
        pod_pred=lambda ps, md: _bool(ps.get("hostNetwork"))))

    def _explicit_false(v):
        return v is False or (isinstance(v, str) and v.lower() == "false")
    rules.append(workload_rule("allow_privilege_escalation", "allowPrivilegeEscalation not false", "authorization",
        ["rule-allow-privilege-escalation"],
        container_pred=lambda ps, c: not _explicit_false((c.get("securityContext") or {}).get("allowPrivilegeEscalation")) and (c.get("securityContext") or {}).get("privileged") is not True))

    def _nonroot_viol(ps, c):
        sc_pod = ps.get("securityContext") or {}
        sc_c = c.get("securityContext") or {}
        if REPAIRED:
            # K8s per-field merge semantics: an explicit container-level value
            # OVERRIDES the pod-level one. The original predicate let an
            # explicit pod-level runAsNonRoot=true mask an explicit
            # container-level false (E17 pod-level precedence masking).
            v_c = sc_c.get("runAsNonRoot")
            if v_c is not None:
                if not _bool(v_c):
                    return True
            elif _bool(sc_pod.get("runAsNonRoot")):
                return False
            u_c = sc_c.get("runAsUser")
            if u_c is not None:
                return u_c == 0
            return sc_pod.get("runAsUser") in (None, 0)
        if _bool(sc_c.get("runAsNonRoot")) or _bool(sc_pod.get("runAsNonRoot")):
            return False
        u = sc_c.get("runAsUser", sc_pod.get("runAsUser"))
        return u in (None, 0)
    rules.append(workload_rule("non_root", "root user / runAsNonRoot unset", "authorization",
        ["non-root-containers"], container_pred=_nonroot_viol))

    rules.append(workload_rule("ro_rootfs", "readOnlyRootFilesystem not true", "authorization",
        ["immutable-container-filesystem"],
        container_pred=lambda ps, c: not _bool((c.get("securityContext") or {}).get("readOnlyRootFilesystem"))))

    def _netraw(ps, c):
        sc = (c.get("securityContext") or {}).get("capabilities") or {}
        drops = sc.get("drop") or []
        if REPAIRED:
            # Linux capability semantics: a capability in BOTH add and drop
            # lists is still granted (add wins). The original predicate let
            # drop:[ALL] mask an explicit add:[NET_RAW] (E17 mechanism).
            adds = sc.get("add") or []
            if "NET_RAW" in adds or "ALL" in adds:
                return True
        return "NET_RAW" not in drops and "ALL" not in drops
    rules.append(workload_rule("drop_net_raw", "NET_RAW not dropped", "authorization",
        ["drop-capability-netraw"], container_pred=_netraw))

    rules.append(workload_rule("caps_added", "any capability added", "authorization",
        ["insecure-capabilities", "psp-deny-allowed-capabilities"],
        container_pred=lambda ps, c: bool(((c.get("securityContext") or {}).get("capabilities") or {}).get("add"))))
    rules.append(workload_rule("no_caps_dropped", "no capabilities dropped", "authorization",
        ["set-drop-any-capability", "psp-required-drop-capabilities"],
        container_pred=lambda ps, c: not (((c.get("securityContext") or {}).get("capabilities") or {}).get("drop"))))

    def _seccomp(ps, c):
        ct = (c.get("securityContext") or {}).get("seccompProfile") or {}
        pt = (ps.get("securityContext") or {}).get("seccompProfile") or {}
        ctype, ptype = ct.get("type"), pt.get("type")
        if ctype is not None:
            return ctype not in ("RuntimeDefault", "Localhost")
        return ptype not in ("RuntimeDefault", "Localhost")
    rules.append(workload_rule("seccomp", "seccompProfile not RuntimeDefault/Localhost", "authorization",
        ["set-seccomp-profile", "set-seccomp-profile-RuntimeDefault"], container_pred=_seccomp))

    def _selinux_viol(ps, c):
        slo = (c.get("securityContext") or {}).get("seLinuxOptions") or (ps.get("securityContext") or {}).get("seLinuxOptions") or {}
        return not all(k in slo for k in ("user", "role", "type"))
    rules.append(workload_rule("selinux", "seLinuxOptions incomplete", "authorization",
        ["set-seLinuxOptions"], container_pred=_selinux_viol))
    rules.append(workload_rule("fsgroup", "fsGroup unset", "authorization",
        ["set-fsgroup-value"], pod_pred=lambda ps, md: ps.get("securityContext", {}).get("fsGroup") is None))
    rules.append(workload_rule("fsgroupchangepolicy", "fsGroupChangePolicy unset", "authorization",
        ["set-fsgroupchangepolicy-value"], pod_pred=lambda ps, md: ps.get("securityContext", {}).get("fsGroupChangePolicy") is None))
    rules.append(workload_rule("supplemental_groups", "supplementalGroups unset", "authorization",
        ["set-supplementalgroups-values"], pod_pred=lambda ps, md: ps.get("securityContext", {}).get("supplementalGroups") is None))
    rules.append(workload_rule("sysctls", "sysctls unset", "authorization",
        ["set-sysctls-params"], pod_pred=lambda ps, md: ps.get("securityContext", {}).get("sysctls") is None))
    rules.append(workload_rule("procmount", "procMount not Default", "authorization",
        ["set-procmount-default"], container_pred=lambda ps, c: str((c.get("securityContext") or {}).get("procMount") or "Default") != "Default"))

    rules.append(workload_rule("hostpath", "hostPath volume", "isolation", ["alert-any-hostpath"],
        pod_pred=lambda ps, md: any("hostPath" in v for v in ps.get("volumes") or [])))
    rules.append(workload_rule("hostpath_rw", "writable hostPath", "isolation", ["alert-rw-hostpath"],
        pod_pred=lambda ps, md: any("hostPath" in v and (v.get("hostPath") or {}).get("type") in ("Directory", "DirectoryOrCreate", "File", "FileOrCreate", "Socket", "", None) for v in ps.get("volumes") or [])))

    def _sock(ps, c):
        for v in ps.get("volumes") or []:
            hp = v.get("hostPath") or {}
            p = str(hp.get("path", ""))
            if p.endswith(".sock"):
                return True
            if REPAIRED and any(p.startswith(pre) for pre in SOCKET_DIR_PREFIXES):
                # directory mounts of runtime socket namespaces expose the
                # same API surface (E17: planted /var/run/docker was missed)
                return True
        return False
    rules.append(workload_rule("sock_mount", "container runtime socket mounted", "isolation",
        ["containers-mounting-docker-socket"], container_pred=_sock))

    def _hostport(ps, c):
        return any((p.get("hostPort") or 0) != 0 for p in c.get("ports") or [])
    rules.append(workload_rule("host_port", "hostPort set", "isolation", ["container-hostPort"], container_pred=_hostport))
    def _priv_port(ps, c):
        ports = c.get("ports") or []
        binds_priv = any((isinstance(p.get("hostPort"), int) and 0 < p["hostPort"] < 1024) or
                         (isinstance(p.get("containerPort"), int) and 0 < p["containerPort"] < 1024) for p in ports)
        drops = ((c.get("securityContext") or {}).get("capabilities") or {}).get("drop") or []
        return binds_priv and "NET_BIND_SERVICE" not in drops and "ALL" not in drops
    rules.append(workload_rule("priv_port", "privileged port binding", "isolation", ["no-privilege-port-binding"], container_pred=_priv_port))
    rules.append(workload_rule("host_aliases", "hostAliases set", "isolation", ["no-hostAliases"],
        pod_pred=lambda ps, md: bool(ps.get("hostAliases"))))
    rules.append(workload_rule("hostprocess", "windows hostProcess", "authorization", ["no-hostprocess-containers"],
        container_pred=lambda ps, c: ((c.get("securityContext") or {}).get("windowsOptions") or {}).get("hostProcess") is True,
        pod_pred=lambda ps, md: ((ps.get("securityContext") or {}).get("windowsOptions") or {}).get("hostProcess") is True))

    rules.append(workload_rule("sudo_entrypoint", "sudo/su in entrypoint", "authorization", ["sudo-in-container-entrypoint"],
        container_pred=lambda ps, c: bool(re.search(r"(?:^|[/\s])(sudo|su)(\s|$)", " ".join(cmdline_of(c))))))

    def _sa_token(ps, md):
        v = ps.get("automountServiceAccountToken")
        return v is None or _bool(v)
    rules.append(workload_rule("sa_token_pod", "serviceAccountToken automounted", "authentication",
        ["automount-default-service-account"], pod_pred=_sa_token))
    rules.append(object_rule("sa_token_sa", "ServiceAccount automount not false", "authentication",
        ["automount-service-account"], {"ServiceAccount"},
        lambda d: not _bool((d.get("automountServiceAccountToken")) if "automountServiceAccountToken" in d else ((d.get("secrets") or [{}])[0].get("name") != "default-token") if d.get("secrets") else True) if False else (d.get("automountServiceAccountToken") is not False)))

    rules.append(workload_rule("no_default_sa", "pod uses default service account", "authorization",
        ["default-service-account", "namespace-without-service-account"],
        pod_pred=lambda ps, md: (ps.get("serviceAccountName") or ps.get("serviceAccount") or "default") == "default"))

    # ============ credentials ============
    def _cred_env(ps, c):
        for e in c.get("env") or []:
            val = str(e.get("value") or "")
            name = str(e.get("name") or "")
            if val and (CRED_PATTERNS.search(name) or CRED_VALUES.search(val)):
                return True
        return False
    rules.append(workload_rule("cred_env", "credential literal in env", "confidential",
        ["rule-credentials-in-env-var", "rule-secrets-in-env-var"], container_pred=_cred_env))

    def _cred_cm(d):
        data = d.get("data") or {}
        for k, v in data.items():
            if CRED_PATTERNS.search(str(k)) or (isinstance(v, str) and CRED_VALUES.search(v)):
                return True
        return False
    rules.append(object_rule("cred_configmap", "credential material in ConfigMap", "confidential",
        ["rule-credentials-configmap"], {"ConfigMap"}, _cred_cm))

    # ============ image hygiene ============
    def _img_unspec(ps, c):
        img = str(c.get("image") or "")
        if "@" in img:
            return False
        if ":" in img:
            return img.split(":")[-1] in ("latest", "")
        return True
    rules.append(workload_rule("img_unspec", "unspecific image tag", "validation", ["used-unspecific-image-tags"], container_pred=_img_unspec))
    rules.append(workload_rule("img_pull_policy", "imagePullPolicy not Always", "validation",
        ["image-pull-policy-is-not-set-to-always"], container_pred=lambda ps, c: str(c.get("imagePullPolicy") or "IfNotPresent") != "Always"))
    rules.append(workload_rule("img_digest", "image without digest", "validation", ["use-image-digest"],
        container_pred=lambda ps, c: "@" not in str(c.get("image") or "")))
    rules.append(workload_rule("img_old_registry", "deprecated registry", "validation", ["rule-identify-old-k8s-registry"],
        container_pred=lambda ps, c: any(s in str(c.get("image") or "") for s in ("gcr.io/google_containers", "k8s.gcr.io", "docker.io/kubernetes"))))

    # ============ probes/resources ============
    # Probe rules apply to main containers only: init and ephemeral containers
    # do not support liveness/readiness probes in the Kubernetes API, so a
    # missing probe there is not decidable evidence (found via E12 negatives).
    def _probe_rule(rid, name, dirs, key):
        def check(docs, path):
            applicable = False
            for kind, nm, ns, md, ps in pod_specs(docs):
                if _is_controlplane_pod(md, ps):
                    continue
                for role, c in containers(ps):
                    if role != "main":
                        continue
                    applicable = True
                    if key not in c:
                        return "VIOLATING"
            if not applicable:
                return "INSUFFICIENT_EVIDENCE"
            return "COMPLIANT"
        return Rule(rid, name, "operating", dirs, "static", check)
    rules.append(_probe_rule("no_liveness", "livenessProbe missing", ["configured-liveness-probe"], "livenessProbe"))
    rules.append(_probe_rule("no_readiness", "readinessProbe missing", ["configured-readiness-probe"], "readinessProbe"))
    rules.append(workload_rule("no_cpu_limit", "cpu limit missing", "operating", ["resources-cpu-limits"],
        container_pred=lambda ps, c: not ((c.get("resources") or {}).get("limits") or {}).get("cpu")))
    rules.append(workload_rule("no_mem_limit", "memory limit missing", "operating", ["resources-memory-limits"],
        container_pred=lambda ps, c: not ((c.get("resources") or {}).get("limits") or {}).get("memory")))
    rules.append(workload_rule("no_cpu_req", "cpu request missing", "operating", ["resources-cpu-requests"],
        container_pred=lambda ps, c: not ((c.get("resources") or {}).get("requests") or {}).get("cpu")))
    rules.append(workload_rule("no_mem_req", "memory request missing", "operating", ["resources-memory-requests"],
        container_pred=lambda ps, c: not ((c.get("resources") or {}).get("requests") or {}).get("memory")))

    # ============ control-plane flags ============
    API = ("kube-apiserver",)
    CM = ("kube-controller-manager",)
    SCH = ("kube-scheduler",)
    ETCD = ("etcd",)
    CP = [
        ("cp_anonymous_auth", "api-server anonymous-auth", ["ensure-that-the-api-server-anonymous-auth-argument-is-set-to-false"], API, "--anonymous-auth", "equals", "false"),
        ("cp_secure_port", "api-server secure-port not 0", ["ensure-that-the-api-server-secure-port-argument-is-not-set-to-0"], API, "--secure-port", "not_equals", "0"),
        ("cp_insecure_port0", "api-server insecure-port=0", ["ensure-that-the-apiserver-insecure-port-argument-is-set-to-0", "insecure-port-flag"], API, "--insecure-port", "equals_or_absent", "0"),
        ("cp_insecure_bind", "insecure-bind-address absent", ["ensure-that-the-apiserver-insecure-bind-address-argument-is-not-set"], API, "--insecure-bind-address", "absent", None),
        ("cp_sa_lookup", "service-account-lookup=true", ["ensure-that-the-api-server-service-account-lookup-argument-is-set-to-true"], API, "--service-account-lookup", "equals", "true"),
        ("cp_token_auth_file", "token-auth-file absent", ["ensure-that-the-api-server-token-auth-file-parameter-is-not-set"], API, "--token-auth-file", "absent", None),
        ("cp_basic_auth_file", "basic-auth-file absent", ["ensure-that-the-apiserver-basic-auth-file-argument-is-not-set"], API, "--basic-auth-file", "absent", None),
        ("cp_client_ca", "client-ca-file set", ["ensure-that-the-api-server-client-ca-file-argument-is-set-as-appropriate"], API, "--client-ca-file", "present", None),
        ("cp_etcd_cafile", "etcd-cafile set", ["ensure-that-the-api-server-etcd-cafile-argument-is-set-as-appropriate"], API, "--etcd-cafile", "present", None),
        ("cp_kubelet_ca", "kubelet-certificate-authority set", ["ensure-that-the-api-server-kubelet-certificate-authority-argument-is-set-as-appropriate"], API, "--kubelet-certificate-authority", "present", None),
        ("cp_sa_key_file", "service-account-key-file is private key", ["ensure-that-the-api-server-service-account-key-file-argument-is-set-as-appropriate"], API, "--service-account-key-file", "endswith", "sa.key"),
        ("cp_tls_cert", "tls-cert-file set", ["ensure-that-the-api-server-tls-cert-file-and-tls-private-key-file-arguments-are-set-as-appropriate"], API, "--tls-cert-file", "present", None),
        ("cp_tls_key", "tls-private-key-file set", ["ensure-that-the-api-server-tls-cert-file-and-tls-private-key-file-arguments-are-set-as-appropriate"], API, "--tls-private-key-file", "present", None),
        ("cp_profiling_api", "api-server profiling=false", ["ensure-that-the-api-server-profiling-argument-is-set-to-false"], API, "--profiling", "equals", "false"),
        ("cp_profiling_cm", "controller-manager profiling=false", ["ensure-that-the-controller-manager-profiling-argument-is-set-to-false"], CM, "--profiling", "equals", "false"),
        ("cp_profiling_sched", "scheduler profiling=false", ["ensure-that-the-scheduler-profiling-argument-is-set-to-false"], SCH, "--profiling", "equals", "false"),
        ("cp_cm_bind", "controller-manager bind 127.0.0.1", ["ensure-that-the-controller-manager-bind-address-argument-is-set-to-127.0.0.1"], CM, "--bind-address", "equals", "127.0.0.1"),
        ("cp_sched_bind", "scheduler bind 127.0.0.1", ["ensure-that-the-scheduler-bind-address-argument-is-set-to-127.0.0.1"], SCH, "--bind-address", "equals", "127.0.0.1"),
        ("cp_cm_root_ca", "controller-manager root-ca-file", ["ensure-that-the-controller-manager-root-ca-file-argument-is-set-as-appropriate"], CM, "--root-ca-file", "endswith", "ca.crt"),
        ("cp_cm_sa_key", "controller-manager sa private key", ["ensure-that-the-controller-manager-service-account-private-key-file-argument-is-set-as-appropriate"], CM, "--service-account-private-key-file", "endswith", "sa.key"),
        ("cp_cm_sa_creds", "use-service-account-credentials=true", ["ensure-that-the-controller-manager-use-service-account-credentials-argument-is-set-to-true"], CM, "--use-service-account-credentials", "equals", "true"),
        ("cp_rotate_cert", "RotateKubeletServerCertificate=true", ["ensure-that-the-controller-manager-RotateKubeletServerCertificate-argument-is-set-to-true"], CM, "--feature-gates", "key_true", "RotateKubeletServerCertificate"),
        ("cp_podgc", "terminated-pod-gc-threshold set", ["ensure-that-the-controller-manager-terminated-pod-gc-threshold-argument-is-set-as-appropriate"], CM, "--terminated-pod-gc-threshold", "present", None),
        ("cp_request_timeout", "request-timeout set-as-appropriate", ["ensure-that-the-api-server-request-timeout-argument-is-set-as-appropriate"], API, "--request-timeout", "appropriate", None),
        ("cp_encryption", "encryption-provider-config set", ["ensure-that-the-api-server-encryption-provider-config-argument-is-set-as-appropriate"], API, "--encryption-provider-config", "present", None),
        ("cp_strong_ciphers", "tls-cipher-suites strong", ["ensure-that-the-API-Server-only-makes-use-of-Strong-Cryptographic-Ciphers"], API, "--tls-cipher-suites", "not_contains", "NULL"),
        ("cp_etcd_cert", "etcd certfile set", ["ensure-that-the-api-server-etcd-certfile-and-etcd-keyfile-arguments-are-set-as-appropriate"], API, "--etcd-certfile", "present", None),
        ("cp_etcd_key", "etcd keyfile set", ["ensure-that-the-api-server-etcd-certfile-and-etcd-keyfile-arguments-are-set-as-appropriate"], API, "--etcd-keyfile", "present", None),
        ("cp_kubelet_cert", "kubelet client certificate set", ["ensure-that-the-api-server-kubelet-client-certificate-and-kubelet-client-key-arguments-are-set-as-appropriate"], API, "--kubelet-client-certificate", "present", None),
        ("cp_kubelet_key", "kubelet client key set", ["ensure-that-the-api-server-kubelet-client-certificate-and-kubelet-client-key-arguments-are-set-as-appropriate"], API, "--kubelet-client-key", "present", None),
        ("cp_kubelet_https", "kubelet-https not false", ["apiserver-opt-kubelet-https"], API, "--kubelet-https", "not_equals", "false"),
        # etcd pod level
        ("etcd_auto_tls", "etcd auto-tls disabled", ["etcd-auto-tls-disabled"], ETCD, "--auto-tls", "not_equals", "true"),
        ("etcd_peer_auto_tls", "etcd peer auto-tls disabled", ["etcd-peer-auto-tls-disabled"], ETCD, "--peer-auto-tls", "not_equals", "true"),
        ("etcd_client_auth", "etcd client-cert-auth", ["etcd-client-auth-cert"], ETCD, "--client-cert-auth", "equals", "true"),
        ("etcd_peer_client_auth", "etcd peer client-cert-auth", ["etcd-peer-client-auth-cert"], ETCD, "--peer-client-cert-auth", "equals", "true"),
        ("etcd_tls_cert", "etcd cert-file set", ["etcd-tls-enabled"], ETCD, "--cert-file", "present", None),
        ("etcd_key_file", "etcd key-file set", ["etcd-tls-enabled"], ETCD, "--key-file", "present", None),
        ("etcd_peer_tls", "etcd peer cert-file set", ["etcd-peer-tls-enabled"], ETCD, "--peer-cert-file", "present", None),
        ("etcd_peer_key", "etcd peer key-file set", ["etcd-peer-tls-enabled"], ETCD, "--peer-key-file", "present", None),
        ("etcd_trusted_ca", "etcd trusted-ca-file set", ["etcd-unique-ca"], ETCD, "--trusted-ca-file", "present", None),
        # audit logging
        ("cp_audit_path", "audit-log-path set", ["ensure-that-the-api-server-audit-log-path-argument-is-set", "k8s-audit-logs-enabled-native-cis"], API, "--audit-log-path", "present", None),
        ("cp_audit_maxage", "audit-log-maxage", ["ensure-that-the-api-server-audit-log-maxage-argument-is-set-to-30-or-as-appropriate"], API, "--audit-log-maxage", "present", None),
        ("cp_audit_maxbackup", "audit-log-maxbackup", ["ensure-that-the-api-server-audit-log-maxbackup-argument-is-set-to-10-or-as-appropriate"], API, "--audit-log-maxbackup", "present", None),
        ("cp_audit_maxsize", "audit-log-maxsize", ["ensure-that-the-api-server-audit-log-maxsize-argument-is-set-to-100-or-as-appropriate"], API, "--audit-log-maxsize", "present", None),
    ]
    for rid, name, dirs, comps, flag, mode, expect in CP:
        rules.append(cp_flag_rule(rid, name, "authentication", dirs, comps, flag, mode, expect))

    # authorization-mode & plugins
    # NOTE: cp_flag_rule's signature is (rid, name, category, dirs, components,
    # flag, mode, expect). The original three calls below omitted `category`,
    # which silently bound the scope tuple ("kube-apiserver",) into `dirs` and
    # left the rules unreachable -- a defect found by the independent
    # certificate verifier (E10), not by any headline metric.
    rules.append(cp_flag_rule("auth_mode_node", "authorization-mode includes Node", "authentication",
        ["ensure-that-the-api-server-authorization-mode-argument-includes-Node"], API, "--authorization-mode", "contains", "Node"))
    rules.append(cp_flag_rule("auth_mode_rbac", "authorization-mode includes RBAC", "authentication",
        ["ensure-that-the-api-server-authorization-mode-argument-includes-RBAC"], API, "--authorization-mode", "contains", "RBAC"))
    rules.append(cp_flag_rule("auth_mode_no_alwaysallow", "authorization-mode not AlwaysAllow", "authentication",
        ["ensure-that-the-api-server-authorization-mode-argument-is-not-set-to-AlwaysAllow"], API, "--authorization-mode", "not_contains", "AlwaysAllow"))

    for rid, dirs, plugin, must in [
        ("plugin_noderestriction", ["ensure-that-the-admission-control-plugin-NodeRestriction-is-set"], "NodeRestriction", True),
        ("plugin_psp", ["ensure-that-the-admission-control-plugin-PodSecurityPolicy-is-set"], "PodSecurityPolicy", True),
        ("plugin_sa", ["ensure-that-the-admission-control-plugin-ServiceAccount-is-set"], "ServiceAccount", True),
        ("plugin_alwayspull", ["ensure-that-the-admission-control-plugin-AlwaysPullImages-is-set"], "AlwaysPullImages", True),
        ("plugin_eventrate", ["ensure-that-the-admission-control-plugin-EventRateLimit-is-set"], "EventRateLimit", True),
        ("plugin_nslifecycle", ["ensure-that-the-admission-control-plugin-NamespaceLifecycle-is-set"], "NamespaceLifecycle", True),
        ("plugin_scdeny", ["ensure-that-the-admission-control-plugin-SecurityContextDeny-is-set-if-PodSecurityPolicy-is-not-used"], "SecurityContextDeny", True),
        ("plugin_denyextip_set", ["ensure-that-the-api-server-DenyServiceExternalIPs-is-set"], "DenyServiceExternalIPs", True),
        ("plugin_denyextip_unset", ["ensure-that-the-api-server-DenyServiceExternalIPs-is-not-set"], "DenyServiceExternalIPs", False),
        ("plugin_alwaysadmit_absent", ["ensure-that-the-admission-control-plugin-AlwaysAdmit-is-not-set"], "AlwaysAdmit", False),
    ]:
        rules.append(plugin_rule(rid, rid, "authentication", dirs, plugin, must_enable=must))

    # ============ PSP objects ============
    PSP = {"PodSecurityPolicy"}
    rules.append(object_rule("psp_privileged", "PSP allows privileged", "authorization", ["psp-deny-privileged-container"], PSP,
        lambda d: (d.get("spec") or {}).get("privileged") is True or (d.get("spec") or {}).get("privileged") is None))
    rules.append(object_rule("psp_hostpid", "PSP allows hostPID", "authorization", ["psp-deny-hostpid"], PSP,
        lambda d: (d.get("spec") or {}).get("hostPID") is not False))
    rules.append(object_rule("psp_hostipc", "PSP allows hostIPC", "authorization", ["psp-deny-hostipc"], PSP,
        lambda d: (d.get("spec") or {}).get("hostIPC") is not False))
    rules.append(object_rule("psp_hostnetwork", "PSP allows hostNetwork", "authorization", ["psp-deny-hostnetwork"], PSP,
        lambda d: (d.get("spec") or {}).get("hostNetwork") is not False))
    rules.append(object_rule("psp_ape", "PSP allows privilege escalation", "authorization", ["psp-deny-allowprivilegeescalation"], PSP,
        lambda d: (d.get("spec") or {}).get("allowPrivilegeEscalation") is not False))
    rules.append(object_rule("psp_root", "PSP allows root", "authorization", ["psp-deny-root-container"], PSP,
        lambda d: ((d.get("spec") or {}).get("runAsUser") or {}).get("rule") != "MustRunAsNonRoot"))
    rules.append(object_rule("psp_netraw", "PSP does not require NET_RAW drop", "authorization", ["psp-drop-capability-net-raw"], PSP,
        lambda d: "NET_RAW" not in ((d.get("spec") or {}).get("requiredDropCapabilities") or []) and "ALL" not in ((d.get("spec") or {}).get("requiredDropCapabilities") or [])))
    rules.append(object_rule("psp_drop", "PSP requires no drop capabilities", "authorization", ["psp-required-drop-capabilities"], PSP,
        lambda d: not ((d.get("spec") or {}).get("requiredDropCapabilities"))))
    rules.append(object_rule("psp_seccomp", "PSP without seccomp restriction", "authorization", ["psp-set-seccompProfile"], PSP,
        lambda d: not [s for s in ((d.get("spec") or {}).get("seccompProfiles") or []) if s != "*"]))
    rules.append(object_rule("psp_allowedcaps", "PSP allows dangerous capabilities", "authorization", ["psp-deny-allowed-capabilities"], PSP,
        lambda d: bool([x for x in ((d.get("spec") or {}).get("allowedCapabilities") or []) if x not in ("NET_BIND_SERVICE", "*")]) or "*" in ((d.get("spec") or {}).get("allowedCapabilities") or [])))
    rules.append(object_rule("psp_fsgroup", "PSP fsGroup RunAsAny", "authorization", ["set-fsgroup-value", "set-fsgroupchangepolicy-value"], PSP,
        lambda d: ((d.get("spec") or {}).get("fsGroup") or {}).get("rule") in ("RunAsAny", None)))
    rules.append(object_rule("psp_suppgroups", "PSP supplementalGroups RunAsAny", "authorization", ["set-supplementalgroups-values"], PSP,
        lambda d: ((d.get("spec") or {}).get("supplementalGroups") or {}).get("rule") in ("RunAsAny", None)))
    rules.append(object_rule("psp_selinux", "PSP seLinux RunAsAny", "authorization", ["set-seLinuxOptions"], PSP,
        lambda d: ((d.get("spec") or {}).get("seLinux") or {}).get("rule") in ("RunAsAny", None)))
    rules.append(object_rule("psp_sysctls", "PSP allows unsafe sysctls", "authorization", ["set-sysctls-params"], PSP,
        lambda d: "*" in ((d.get("spec") or {}).get("allowedUnsafeSysctls") or []) or bool(set((d.get("spec") or {}).get("allowedUnsafeSysctls") or []) - {"kernel.shm_rmid_forced", "net.ipv4.ip_local_port_range", "net.ipv4.tcp_syncookies", "net.ipv4.ping_group_range", "net.ipv4.ip_unprivileged_port_start"})))

    def _high_uid_viol(ps, md):
        sc = ps.get("securityContext") or {}
        u = sc.get("runAsUser")
        return isinstance(u, int) and 0 < u < 10000
    rules.append(workload_rule("use_high_uid", "uid below 10000", "authorization", ["use-high-uid"], pod_pred=_high_uid_viol))
    rules.append(object_rule("psp_high_uid", "PSP allows low uid", "authorization", ["use-high-uid"], PSP,
        lambda d: ((d.get("spec") or {}).get("runAsUser") or {}).get("rule") in ("RunAsAny",) or max([r.get("max", 0) for r in ((d.get("spec") or {}).get("runAsUser") or {}).get("ranges") or []] or [0]) < 10000 and ((d.get("spec") or {}).get("runAsUser") or {}).get("rule") != "MustRunAsNonRoot"))
    if REPAIRED:
        # E26: credential-marker detection is an under-approximation by
        # construction -- "no marker matched" cannot certify "no credential
        # present". Demote a clean COMPLIANT verdict to INSUFFICIENT_EVIDENCE
        # for the two credential rules (Reviewer round 6, P0).
        for i, r in enumerate(rules):
            if r.id in ("cred_env", "cred_configmap"):
                orig = r.check
                def _ie_wrapped(docs, path, _o=orig):
                    v = _o(docs, path)
                    return "INSUFFICIENT_EVIDENCE" if v == "COMPLIANT" else v
                rules[i] = Rule(r.id, r.name, r.category, r.dirs, r.scope, _ie_wrapped)
    return rules


if __name__ == "__main__":
    rs = build_rules()
    out = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "results", "e1_canonical_rules.json")
    json.dump([{"id": r.id, "name": r.name, "category": r.category, "dirs": r.dirs, "scope": r.scope} for r in rs],
              open(out, "w", encoding="utf-8"), indent=1)
    print("rules:", len(rs))
