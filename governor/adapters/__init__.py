from .base import Adapter, cgroup_v2_caps
from .firecracker import FirecrackerAdapter
from .docker import DockerAdapter, PodmanAdapter
from .cloudhypervisor import CloudHypervisorAdapter
from .libvirt import LibvirtAdapter
from .oci import OCIRuntimeAdapter, KataAdapter, GvisorAdapter
from .wasm import WasmtimeAdapter, WasmEdgeAdapter, NspawnAdapter, LxcAdapter

REGISTRY = {
    "firecracker": FirecrackerAdapter,
    "cloudhypervisor": CloudHypervisorAdapter,
    "libvirt": LibvirtAdapter,              # qemu/kvm; set uri for xen:/// or lxc:///
    "docker": DockerAdapter,
    "podman": PodmanAdapter,
    "kata": KataAdapter,
    "gvisor": GvisorAdapter,
    "oci": OCIRuntimeAdapter,
    "wasmtime": WasmtimeAdapter,
    "wasmedge": WasmEdgeAdapter,
    "nspawn": NspawnAdapter,
    "lxc": LxcAdapter,
}


def get_adapter(name, dry_run=True, cfg=None):
    if name not in REGISTRY:
        raise KeyError(f"unknown runtime {name!r}; known: {', '.join(sorted(REGISTRY))}")
    return REGISTRY[name](dry_run=dry_run, cfg=cfg)


class NullAdapter(Adapter):
    name = "null"
    def provision(self, env_id, domain, limits): return {"id": env_id, "last_domain": None, "dirty": False, "attested": True}
    def reimage(self, env_id): return {"reimaged": env_id}
    def start(self, env_id): return {"started": env_id}
    def destroy(self, env_id, scrub): return {"destroyed": env_id, "scrub": scrub}
    def attest(self, env_id): return True
