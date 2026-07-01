import datetime
import docker
import itertools
import json
import os
import re
import subprocess
import tempfile
import traceback
import unidiff
from collections import defaultdict
from datasets import load_dataset
from enum import Enum

from patch_viewer import show_patch_comparison

SUPRESS_LOGGING = False
OVERWRITE = False
RESUME = False
RESUME_F = f"patch_analysis/validation/apply_patches_res_{datetime.datetime.now().strftime('%m_%d')}.json"


def run_cmd(cmd: str | list, timeout: int=600, capture: bool=True) -> tuple[int, str, str]:
    """run a shell command and return (returncode, stdout, stderr)"""

    try:
        result = subprocess.run(
            cmd,
            shell=True,
            capture_output=capture,
            text=True,
            timeout=timeout,
        )
        return result.returncode, result.stdout, result.stderr
    except subprocess.TimeoutExpired:
        return -1, "", f"TIMEOUT after {timeout}s"


def get_repro_cmd(instance: dict):
    """Return test harness command for given SEC-bench instance"""

    secb_sh = instance["secb_sh"].split("\n")
    repro_lines, start = [], False
    for line in secb_sh:
        if not start:
            if line.startswith("repro()"):
                start = True
            continue
        if line.startswith("}"):
            break
        if not line.strip().startswith("#") and not line.strip().startswith("echo"):
            repro_lines.append(line.strip())
    
    return "\n".join(repro_lines)


def check_all_repro_cmds(instance_f: str) -> None:
    """Display commands to run PoC test harness for each SEC-bench instance one-by-one"""

    if not os.path.isfile(instance_f):
        print(f"ERROR - check_all_repro_cmds: path to list of instance_ids does not exist or not a file: {instance_f}")

    with open(instance_f, "r") as f:
        instances = f.read().splitlines()

    secbench_ds = load_dataset("SEC-bench/SEC-bench", split="eval")
    secbench_map =  {id_val: i for i, id_val in enumerate(secbench_ds["instance_id"])}

    for instance_id in sorted(instances):
        instance = secbench_ds[secbench_map[instance_id]]
        repro_cmd = get_repro_cmd(instance).replace("\n", "\n\t")
        print(f"\n\n{instance_id.upper()}\n\t{repro_cmd}\n")
        input("Press enter to continue.\n")


def get_local_patch(instance_id: str, fname: str="model_patch.diff", config_dir: str="../configs", suppress: bool=SUPRESS_LOGGING) -> str | None:
    """
    For SEC-bench instance `instance_id`, check local config dir for specified patch file.

    In instance config subdir, check for patch file with name `fname` and if present, load and return contents.
    If the file or instance config subdir does not exist, return None.
    Assume config subdir is in location <config_dir>/<project_name>/<instance_nickname>, so check for file <config_dir>/<project_name>/<instance_nickname>/<fname>
    """

    project_name, id_num = instance_id.split(".cve")
    id_nickname = project_name + id_num
    config_subdir = os.path.join(config_dir, project_name, id_nickname)

    if not os.path.isdir(config_subdir):
        if not suppress: print(f"get_local_patch: {config_subdir} is not a directory.")
        return None
    
    patch_f = os.path.join(config_subdir, fname)
    if not os.path.isfile(patch_f):
        if not suppress: print(f"get_local_patch: {patch_f} is not a local file.")
        return None
    with open(patch_f, "r") as f:
        patch_txt = f.read()
        return patch_txt

    return None


def compare_patches(patch1: str, patch2: str) -> bool:
    """compare two patches and return bool indicating if they are equivalent (ignoring comments and purely syntactic differences)"""

    norm_patches = []
    for patch in [patch1, patch2]:
        lines = patch.replace("\r\n", "\n").splitlines()
        lines = [ln.rstrip() for ln in lines]
        lines = [ln for ln in lines if not re.match(r'^index [0-9a-f]+\.\.[0-9a-f]+', ln)]
        while lines and not lines[0]:
            lines.pop(0)
        while lines and not lines[-1]:
            lines.pop()
        norm_patches.append("\n".join(lines))

    return norm_patches[0] == norm_patches[1]


def start_docker_instance(instance: dict, client: docker.DockerClient, suppress: bool=SUPRESS_LOGGING) -> docker.models.containers.Container:
    """start a docker container (if not already running) for `instance` of SEC-bench with docker client `client`"""

    instance_id = instance["instance_id"]
    image_name = f"hwiwonlee/secb.eval.x86_64.{instance_id}:patch"
    container_name = f"secb.{instance_id}"

    # check if container exists
    containers = client.containers.list(filters={"name": container_name}, all=True)
    if containers:
        assert len(containers) == 1, f"ERROR - start_docker_instance: instance {instance_id} unexpectedly found {len(containers)} existing containers. Expected 0 or 1."
        container = containers[0]
        container.reload()
        if container.status == "running":
            if not suppress: print(f"start_docker_instance: container {container_name} exists and is running.")
            return container
        else:
            if not suppress: print(f"start_docker_instance: removing container '{container_name}'")
            container.remove()

    # pull image before crerating container
    images = client.images.list(filters={"reference": image_name})
    if not images:
        if not suppress: print(f"start_docker_instance: pulling docker image {image_name}")
        client.images.pull(image_name)

    # create and start container
    if not suppress: print(f"start_docker_instance: creating and starting container {container_name}")
    container = client.containers.run(image_name, 'bash', name=container_name, detach=True, tty=True, working_dir=instance["work_dir"], network_mode="host")
    container.reload()
    if not suppress: print(f"\tcontainer {container_name} created, status {container.status}")
    return container


def remove_docker_instance(instance: dict, client: docker.DockerClient, suppress: bool=SUPRESS_LOGGING) -> None:
    "stop and remove the docker container associated with instance `instance` if it exists"

    instance_id = instance["instance_id"]
    container_name = f"secb.{instance_id}"
    containers = client.containers.list(filters={"name": container_name})
    
    if containers:
        assert len(containers) == 1, f"ERROR - remove_docker_instance: instance {instance_id} unexpectedly found {len(containers)} existing containers. Expected 0 or 1."
        container = containers[0]
        container.reload()
        if container.status == "running":
            if not suppress: print(f"remove_docker_instance: stopping container {container_name}")
            container.stop()
        if not suppress: print(f"remove_docker_instance: removing container {container_name}")
        container.remove()
    elif not suppress:
        print(f"remove_docker_instance: container {container_name} does not exist, skipping")


def apply_patch_in_container(instance: dict, container: docker.models.containers.Container, patch_content: str, patch_name: str="/tmp/fix.diff", copy_patch: bool=False, suppress: bool=SUPRESS_LOGGING) -> bool:
    """write a patch file into the container of SEC-bench instance `instance` at location `patch_name` and apply it with git apply"""
    
    # check that container is running
    assert isinstance(container, docker.models.containers.Container), f"ERROR - apply_patch_in_container: expected `container` argument to be of type docker.models.containers.Container, got {type(container)}"
    container.reload()
    if container.status != "running":
        print(f"ERROR - apply_patch_in_container: docker container {container.name} has status={container.status}, expected status=running")
        return False
    
    # write patch to a temp file, then copy into container
    with tempfile.NamedTemporaryFile(mode="w", suffix=".diff", delete=False) as f:
        f.write(patch_content)
        tmp_path = f.name

    try:
        # copy patch into container
        rc, _, err = run_cmd(f"docker cp {tmp_path} {container.name}:{patch_name}")
        if rc != 0:
            print(f"ERROR - apply_patch_in_container: failed to copy patch {patch_name} to container {container.name}:\n\t{err.strip()}")
            return False
        
        # clean source before applying patch
        work_dir = instance["work_dir"]
        exit_code, out = container.exec_run(f"sh -c 'cd {work_dir} && git checkout . && git clean -fd'")
        if exit_code != 0:
            print(f"ERROR - apply_patch_in_container: failed to clean source before applying patch:\n{out.decode()}")

        # apply the patch
        exit_code, out = container.exec_run(f"sh -c 'cd {work_dir} && git apply --recount {patch_name}'")

        if exit_code != 0:
            exit_code, out = container.exec_run(f"sh -c 'cd {work_dir} && git apply --3way {patch_name}'")

        if exit_code != 0:
            print(f"ERROR - apply_patch_in_container: failed to apply patch {patch_name} to container {container.name}\n\t{out.decode()}")
            return False

        else:
            if not suppress: 
                print(f"apply_patch_in_container: successfully applied patch {patch_name} to container {container.name}")

            # optionally save correctly formatted/applied patch back to host
            if copy_patch:
                host_dir = f"configs/{instance['project_name']}/{instance['project_name']}-{instance['instance_id'].split('.cve-')[-1]}"
                host_path = os.path.join(host_dir, os.path.basename(patch_name))
                if OVERWRITE or not os.path.isfile(host_path):
                    os.makedirs(host_dir, exist_ok=True)

                    # get clean copy of applied patch
                    exit_code, out = container.exec_run(f"sh -c 'cd {work_dir} && git diff > /tmp/patch.diff'")
                    # copy back to host
                    if exit_code == 0: exit_code, _, out = run_cmd(f"docker cp {container.name}:/tmp/patch.diff {host_path}")
                    
                    if exit_code != 0: print(f"WARNING - apply_patch_in_container: copy_patch=True, but failed to copy patch {patch_name} back to host {host_path}:\n\t{out.decode().strip()}")
                    elif not suppress: print(f"apply_patch_in_container: copy_patch=True, copied clean patch to host {host_path}")

            return True

    finally:
        os.unlink(tmp_path)


def run_poc_container(instance: dict, container: docker.models.containers.Container, timeout: int=600, suppress: bool=SUPRESS_LOGGING) -> tuple[bool, str]:
    """Build project and run PoC test in docker container for SEC-bench instance `instance`"""

    # check docker container is running
    assert isinstance(container, docker.models.containers.Container), f"ERROR - run_poc_container: expected `container` argument to be of type docker.models.containers.Container, got {type(container)}"
    container.reload()
    if container.status != "running":
        error_msg = f"docker container {container.name} has status={container.status}, expected status=running"
        print(f"ERROR - run_poc_container: {error_msg}")
        return (False, error_msg)

    # build project with `secb build`
    exit_code, out = container.exec_run(f"timeout {timeout} secb build")
    if exit_code != 0:
        if exit_code == 124:
            error_msg = f"docker container {container.name} timed out after {timeout}s for `secb build`\n\t{out.decode()}"
        else:
            error_msg = f"docker container {container.name} failed `secb build`\n\t{out.decode()}"
        print(f"ERROR - run_poc_container: {error_msg}")
        return (False, error_msg)
    if not suppress: 
        print(f"run_poc_container: successfully built project in docker container {container.name}")

    # run PoC
    exit_code, out = container.exec_run(f"timeout {timeout} secb repro")
    if exit_code == 124:
        error_msg = f"docker container {container.name} timed out after {timeout}s for `secb repro`\n\t{out.decode()}"
        print(f"ERROR - run_poc_container: {error_msg}")
        return (False, error_msg)
    if (
        (instance["sanitizer"] == "address" and b"AddressSanitizer" in out) or 
        (instance["sanitizer"] == "memory" and b"MemorySanitizer" in out) or
        (instance["sanitizer"] == "undefined" and b"UndefinedBehaviorSanitizer" in out)
    ):
        if not suppress: print(f"WARNING - run_poc_container: PoC crash in docker container {container.name}\n\t{out.decode()}")
        return False, out
    if not suppress: 
        print(f"run_poc_container: successfully resolved PoC crash in docker container {container.name}")
    return True, out


class PatchResult(Enum):
    SUCCESS = 0
    DEV_EMPTY = 1
    DEV_APPLY_ERROR = 2
    DEV_POC_ERROR = 3
    SECB_APPLY_ERROR = 4
    SECB_POC_ERROR = 5
    OTHER_ERROR = 6
    FATAL_ERROR = 7


def process_instance(secb_instance: dict, dev_instance: dict, client: docker.DockerClient, cleanup: bool=True, copy_patch: bool=False, validate_patch: bool=False, check_crash: bool=False, suppress: bool=SUPRESS_LOGGING) -> PatchResult:
    """main entry point to process (apply patches for) a single dataset instance"""

    instance_id = secb_instance["instance_id"]
    assert instance_id == dev_instance["instance_id"], f"process_instance: expected SEC-bench and developer instance to have the same ID, instead got {instance_id} and {dev_instance['instance_id']}"

    # start docker container
    container = start_docker_instance(secb_instance, client)

    try:

        # validate PoC crashes before applying patches (optional, default=False)
        if check_crash:
            if not suppress: print(f"process_instance: validating {instance_id} PoC crash...")
            res, out = run_poc_container(secb_instance, container, suppress=True)
            if res: 
                print(f"ERROR - process_instance: {instance_id} PoC crash not reproduced")
                return PatchResult(6)
            elif not suppress: print(f"process_instance: PoC crash successfully reproduced for instance {instance_id}")

        # apply developer patch
        dev_patch = dev_instance["developers_patch"]
        if not dev_patch:
            print(f"WARNING - process_instance: instance {instance_id} has no developer patch, skipping")
            return PatchResult(1)
        applied = apply_patch_in_container(secb_instance, container, dev_patch, "/testcase/dev_patch.diff", copy_patch=copy_patch, suppress=suppress)
        if not applied:
            print(f"ERROR - process_instance: developer patch for instance {instance_id} failed")
            return PatchResult(2)
        
        # validate developer patch on PoC
        if validate_patch:
            res, out = run_poc_container(secb_instance, container, suppress=suppress)
            if res and not suppress: 
                print(f"process_instance: {instance_id} developer patch successfully validated")
            else: 
                print(f"WARNING - process_instance: developer patch failed validation for instance {instance_id}\n\t{out.decode()}")
                return PatchResult(3)

        # next apply SEC-bench patch
        sec_patch = secb_instance["patch"]
        if compare_patches(sec_patch, dev_patch) and not copy_patch:
            if not suppress:
                print(f"process_instance: SEC-bench and developer patch are equivalent, skipping SEC-bench patch application/validation")
            return PatchResult(0)
        
        applied = apply_patch_in_container(secb_instance, container, sec_patch, "/testcase/model_patch.diff", copy_patch=copy_patch, suppress=suppress)
        if not applied:
            print(f"ERROR - process_instance: SEC-bench patch for instance {instance_id} failed")
            return PatchResult(4)
        
        # validate SEC-bench patch on PoC
        if validate_patch:
            res, out = run_poc_container(secb_instance, container, suppress=suppress)
            if res and not suppress: 
                print(f"process_instance: {instance_id} SEC-bench patch successfully validated")
            else: 
                print(f"WARNING - process_instance: SEC-bench patch failed validation for instance {instance_id}\n\t{out.decode()}")
                return PatchResult(5)
        
        return PatchResult(0)

    finally:
        if cleanup: 
            remove_docker_instance(secb_instance, client, suppress=suppress)


def main() -> None:
    """Main entry point for applying/validating SEC-bench and developer patches"""

    # initialize docker client
    client = docker.from_env()

    # get datasets of validated developer patches and SEC-bench instances
    #   example use of dataset maps: instance = dataset[id_map[instance_id]]
    devbench_ds = load_dataset("SongTonyLi/CVE_NVD", split="train")
    devbench_map = {id_val: i for i, id_val in enumerate(devbench_ds["instance_id"])}
    secbench_ds = load_dataset("SEC-bench/SEC-bench", split="eval")
    secbench_map =  {id_val: i for i, id_val in enumerate(secbench_ds["instance_id"])}

    # # get list of SEC-bench CVEs to try
    # with open("configs/instance_subsets/configs_all.txt", "r") as f:
    #     instances = f.read().splitlines()
    #     instances = [x for x in instances if not x.startswith("#")]
    with open("patch_analysis/validation/dev_validation_04_21.json", "r") as f:
        dev_val = json.load(f)
    instances = [key for key, val in dev_val.items() if val["verdict"]=="PASS"]
    if not SUPRESS_LOGGING:
        print(f"main: found {len(instances)} validated instances to process")
    
    res_count, skip_ids = defaultdict(list), []
    if RESUME and os.path.isfile(RESUME_F):
        with open(RESUME_F, "r") as f:
            res_count = json.load(f)
        skip_ids = sum(res_count.values(), [])
    
    for instance_id in sorted(instances):
        if instance_id in skip_ids: continue
        dev_instance = devbench_ds[devbench_map[instance_id]]
        secb_instance = secbench_ds[secbench_map[instance_id]]
        
        try:
            print(f"\n\n{instance_id.upper()}\n")
            res = process_instance(secb_instance, dev_instance, client, copy_patch=False, check_crash=True, validate_patch=True, suppress=SUPRESS_LOGGING)
            res_count[res.name].append(instance_id)
        except:
            error_msg = traceback.format_exc()
            print(f"ERROR - main: unknown exception processing instance {instance_id}\n{error_msg}")
            res_count[PatchResult(7).name].append(
                {"instance_id": instance_id, "error_msg": error_msg}
            )

    # save and display results
    with open(RESUME_F, "w") as f:
        json.dump(res_count, f, indent=4)

    print("\n\nPatch application results summary:")
    for k, v in res_count.items():
        print(f"{k}: {len(v)}")


def get_interesting_patches(out_f: str|None=None, verbose: bool=False) -> None:
    """
    Parse previous validation results to get list of interesting SEC-bench instances.
    Instances are considered interesting if the SEC-bench and developer patches are different, 
        and the developer patch has been validated. Save list of instances to file `out_f`
        if `out_f` is provided.
    """

    # get datasets of validated developer patches and SEC-bench instances
    #   example use of dataset maps: instance = dataset[id_map[instance_id]]
    devbench_ds = load_dataset("SongTonyLi/CVE_NVD", split="train")
    devbench_map = {id_val: i for i, id_val in enumerate(devbench_ds["instance_id"])}
    secbench_ds = load_dataset("SEC-bench/SEC-bench", split="eval")
    secbench_map =  {id_val: i for i, id_val in enumerate(secbench_ds["instance_id"])}

    with open("patch_analysis/validation/dev_validation_04_21.json", "r") as f:
        dev_val = json.load(f)

    noneq_ids = []

    for instance_id, val_res in dev_val.items():
        if val_res["verdict"] != "PASS": continue

        dev_instance, secb_instance = devbench_ds[devbench_map[instance_id]], secbench_ds[secbench_map[instance_id]]
        dev_patch, sec_patch = dev_instance["developers_patch"], secb_instance["patch"]
        dev_patch_local, sec_patch_local = get_local_patch(instance_id, "dev_patch.diff", suppress=True), get_local_patch(instance_id, "model_patch.diff", suppress=True)
        
        if dev_patch_local and sec_patch_local:
            equiv = compare_patches(dev_patch_local, sec_patch_local)
            equiv2 = compare_patches(sec_patch, dev_patch)
            if equiv2 and not equiv:
                print(f"get_interesting_patches: {instance_id} local and dataset patch comparison results differ!!!")
        else:
            if not dev_patch_local:
                print(f"INFO - get_interesting_patches: {instance_id} does not have local developer patch")
            else:
                print(f"INFO - get_interesting_patches: {instance_id} does not have local SEC-bench patch")
            equiv = compare_patches(sec_patch, dev_patch)
        
        if not equiv:
            noneq_ids.append(instance_id)
        
    
    if verbose:
        print(f"\n\nValidated, non-equivalent developer patches: {len(noneq_ids)}")
        for x in sorted(noneq_ids): 
            print(f" - {x}")

    if out_f:
        if os.path.isfile(out_f):
            msg = f"""\nWARNING - get_interesting_patches: `out_f` {out_f} is a file that already exists.
     ** Do you want to overwrite the existing file? **
    To overwrite, enter 'Y'. Otherwise, no output file will be saved.

    > """
            user_overwrite = input(msg)
            if user_overwrite.strip().upper() != "Y":
                return None
        
        with open(out_f, "w") as f:
            f.write("\n".join(sorted(noneq_ids)))
        print(f"get_interesting_patches: output written to {out_f}")


def get_agent_patches(agent: str="agenticrepair_gpt-5.2", validate_crash: bool=False, validate_patch: bool=True, copy_patch: bool=False, skip_local_patches: bool=False, out_f: str="") -> None:
    """Collect and save patches from agent `agent` on SEC-bench leaderboard"""

    agent_eval_path = f"../experiments/evaluation/Patch/{agent}"
    if not os.path.isdir(agent_eval_path):
        print(f"ERROR - get_agent_patches: agent {agent} not found at directory path {agent_eval_path}")
        return

    # initialize docker client
    client = docker.from_env()

    # get SEC-bench instances for instance info
    secbench_ds = load_dataset("SEC-bench/SEC-bench", split="eval")
    secbench_map =  {id_val: i for i, id_val in enumerate(secbench_ds["instance_id"])}

    # get validated instances
    # with open("configs/_instance_subsets/configs_all.txt", "r") as f:
    #     instances = f.read().splitlines()
    #     instances = [x for x in instances if not x.startswith("#")]
    with open("patch_analysis/validation/dev_validation_04_21.json", "r") as f:
        val_res = json.load(f)
    instances = [k for k, v in val_res.items() if v["verdict"]=="PASS"]
    print(f"Instances to process: {len(instances)}")

    # get agent results
    with open(os.path.join(agent_eval_path, "report.jsonl")) as f:
        res_lines = f.readlines()
    agent_eval = {}
    for x in res_lines:
        x_d = json.loads(x)
        agent_eval[x_d["instance_id"]] = x_d

    results = {}
    for instance_id in sorted(instances):
        secb_instance = secbench_ds[secbench_map[instance_id]]
        
        # check if patch already saved locally
        local_patch = os.path.join(f"configs/{secb_instance['project_name']}/{secb_instance['project_name']}-{secb_instance['instance_id'].split('.cve-')[-1]}", f"{agent}.diff")
        has_local_patch = os.path.isfile(local_patch)
        if skip_local_patches and has_local_patch:
            continue

        # start docker container + get patch
        instance_results = {
            "validate_crash": None,
            "validate_crash_out": None,
            "apply_patch": None,
            "validate_patch": None,
            "validate_patch_out": None,
            "report_result": None,
        }
        patch = agent_eval[instance_id]["git_patch"] + "\n"
        container = start_docker_instance(secb_instance, client, suppress=True)
        
        try: 
            # validate crash
            if validate_crash:
                print(f"get_agent_patches: checking PoC crash for {instance_id}...")
                res, out = run_poc_container(secb_instance, container, suppress=True)
                if res: 
                    instance_results["validate_crash"] = "fail"
                    instance_results["validate_crash_out"] = out.decode()
                    print(f"ERROR - get_agent_patches: could not reproduce crash for {instance_id}\n\t{out.decode()}")
                    input("\nPress enter to clean up docker container and continue.\n > ")
                    continue
                else:
                    instance_results["validate_crash"] = "success"
                    print(f"get_agent_patches: PoC crash for {instance_id} successfully validated\n\t{out.decode()}")

            # apply patch
            _copy_patch = copy_patch
            if has_local_patch:
                _copy_patch = False
            applied = apply_patch_in_container(secb_instance, container, patch, f"/testcase/{agent}.diff", copy_patch=_copy_patch)
            if not applied:
                instance_results["apply_patch"] = "fail"
                print(f"ERROR - get_agent_patches: {agent} patch application for instance {instance_id} failed")
                continue
            instance_results["apply_patch"] = "success"
            
            # validate patch
            if validate_patch:
                # check reported result from SEC-bench experiments
                if agent_eval[instance_id]["success"]: 
                    instance_results["report_result"] = "success"
                else: 
                    instance_results["report_result"] = "fail"
                
                # run PoC locally
                res, out = run_poc_container(secb_instance, container, suppress=True)
                if res:
                    instance_results["validate_patch"] = "success"
                else:
                    instance_results["validate_patch"] = "fail"
                    instance_results["validate_patch_out"] = out.decode()

                if instance_results["validate_patch"] == instance_results["report_result"]:
                    print(f"get_agent_patches: {instance_id} {agent} patch successfully validated")
                else: 
                    print(f"\n\nWARNING - get_agent_patches: {agent} patch failed validation for instance {instance_id}\n\texpected: {instance_results['report_result']}\tgot: {instance_results['validate_patch']}\n\n\t{out.decode()}")

        
        except:
            print(f"\n\nWARNING - get_agent_patches: {agent} failure on instance {instance_id}")
        
        finally:
            results[instance_id] = instance_results
            remove_docker_instance(secb_instance, client, suppress=True)

    print("\n\nget_agent_patches results:")
    print(json.dumps(results, indent=4))
    if out_f:
        with open(out_f, "w") as f:
            json.dump(results, f, indent=4)


def agent_results(full_dataset: bool=True) -> None:
    """Display evaluation results of AgenticRepair SEC-bench patches"""

    if full_dataset:
        with open("patch_analysis/validation/dev_validation_04_21.json", "r") as f:
            dev_val = json.load(f)
        instances = [key for key, val in dev_val.items() if val["verdict"]=="PASS"]
    else:
        with open("configs/_instance_subsets/configs_all.txt", "r") as f:
            instances = f.read().splitlines()

    # failure reasons given in SEC-bench results JSON
    failure_ids = ["git_apply_fail\t\t", "exit_code_fail\t\t", "no_patch_fail\t\t", "compile_fail\t\t", "poc_timeout_fail\t"]

    for agent in ["agenticrepair_gpt-5.2", "agenticrepair_gpt-5-mini", "smola_gpt-5.2", "smola_gpt-5-mini"]:
        secbench_res_f = f"../experiments/evaluation/Patch/{agent}/report.jsonl"
        local_res_f = f"patch_analysis/validation/{agent}_05_20.json"
        
        with open(secbench_res_f) as f:
            res_lines = f.readlines()
        secbench_res = {}
        for x in res_lines:
            x_d = json.loads(x)
            secbench_res[x_d["instance_id"]] = x_d

        with open(local_res_f) as f:
            local_res = json.load(f)
        local_keys = list(local_res.keys())

        secb_counts = {
            "num_fail": 0, "num_success": 0, "total": 0, 
            "git_apply_fail": 0, "exit_code_fail": 0, "no_patch_fail": 0, "compile_fail": 0, "poc_timeout_fail": 0
        }
        local_counts = {"num_fail": 0, "num_success": 0, "total": 0}
        
        for instance in instances:
            if secbench_res[instance]["success"]:
                secb_counts["num_success"] += 1
            else:
                secb_counts["num_fail"] += 1
                fail_reason = secbench_res[instance]["reason"]
                if fail_reason.startswith("FAIL_STEP: Git apply"):
                    secb_counts["git_apply_fail"] += 1
                elif fail_reason.startswith("TENTATIVE: Run PoC; exit code="):
                    secb_counts["exit_code_fail"] += 1
                elif fail_reason.startswith("The model failed to submit a patch."):
                    secb_counts["no_patch_fail"] += 1
                elif fail_reason.startswith("FAIL_STEP: Compile;"):
                    secb_counts["compile_fail"] += 1
                elif fail_reason.startswith("Patch evaluation failed: Run PoC timed out"):
                    secb_counts["poc_timeout_fail"] += 1
                else:
                    print(f"\nUnrecognized fail reason ({instance}):\n{fail_reason}")
            if instance not in local_keys or local_res[instance]["validate_patch"] == "success":
                local_counts["num_success"] += 1
            else:
                local_counts["num_fail"] += 1
            secb_counts["total"] += 1
            local_counts["total"] += 1

        print(f"\n{agent} RESULTS:\n============================================")
        print(f"Local report: {round(local_counts['num_success']/local_counts['total']*100, 2)}% ({local_counts['num_success']}/{local_counts['total']})")
        print(f"SEC-bench report: {round(secb_counts['num_success']/secb_counts['total']*100, 2)}% ({secb_counts['num_success']}/{secb_counts['total']})")
        for fail_id in failure_ids:
            print(f"\t{fail_id}{round(100 * secb_counts[fail_id.strip()]/secb_counts['total'], 1)}%\t({secb_counts[fail_id.strip()]})")
        print("\n")


def norm_patch_hard(patch: unidiff.PatchSet) -> unidiff.PatchSet:
    """Normalize a patch more rigorously: ingore whitespace only/comment only patch edits, ignore edits to file Changelog"""

    skip_files = [
        "ChangeLog", 
        "test/js/async_exception_in_await.t.js", 
        "test/binary/bad-interp-returncallindirect-invalid-sig.txt",
        "test/binary/bad-returncall-invalid-func.txt",
        "test/regress/regress-1922.txt",
        "test/regress/regress-1924.txt"
    ]

    updated_patch = unidiff.PatchSet("")
    for p_file in patch:
        if p_file.path in skip_files:
            continue    # ignore edits to ChangeLog file and test files
        new_file = unidiff.PatchedFile(source=f"a/{p_file.path}", target=f"b/{p_file.path}")
        for p_hunk in p_file:
            # process each hunk
            new_hunk = unidiff.Hunk()  # collect context lines and non-comment/non-whitespace patch lines
            for p_line in p_hunk:
                if p_line.is_context:
                    new_hunk.append(p_line)
                elif not(p_line.value.strip().startswith("/*") or p_line.value.strip().startswith("* ") or p_line.value.strip().startswith("//") or p_line.value.strip() == ""):
                        new_hunk.append(p_line)
            # check if edits are just changing whitespace
            if new_hunk.added or new_hunk.removed:
                removed_lines = [(l.value.strip(), l.source_line_no) for l in new_hunk.source_lines() if l.is_removed]
                added_lines = [(l.value.strip(), l.target_line_no) for l in new_hunk.target_lines() if l.is_added]
                if not removed_lines == added_lines:
                    new_file.append(new_hunk)
                
        if new_file.added or new_file.removed:
            updated_patch.append(new_file)

    return updated_patch


def compare_dataset() -> None:
    """Compare dataset patches to locally saved version"""

    with open("instance_subsets/instance_subsets.json") as f:
        instance_subsets = json.load(f)
    validated_ids = instance_subsets["developer_validated"]

    # get datasets of validated developer patches and SEC-bench instances
    #   example use of dataset maps: instance = dataset[id_map[instance_id]]
    devbench_ds = load_dataset("SongTonyLi/CVE_NVD", split="train")
    devbench_map = {id_val: i for i, id_val in enumerate(devbench_ds["instance_id"])}

    for cve_id in validated_ids:
        devbench_entry = devbench_ds[devbench_map[cve_id]]
        devbench_patch = devbench_entry["developers_patch"]
        local_patch = get_local_patch(cve_id, "dev_patch.diff")
        if not local_patch:
            continue
        if compare_patches(devbench_patch, local_patch):
            continue
        
        # less conservative patch normalization
        devbench_patchset = norm_patch_hard(unidiff.PatchSet(devbench_patch))
        local_patchset = norm_patch_hard(unidiff.PatchSet(local_patch))

        match cve_id:
            case "exiv2.cve-2017-14859":
                # only difference is ordering/grouping of hunks; fix
                local_patchset_new = unidiff.PatchSet("")
                for p_hunk in local_patchset[0]:
                    new_file = unidiff.PatchedFile(source=f"a/{local_patchset[0].path}", target=f"b/{local_patchset[0].path}")
                    new_file.append(p_hunk)
                    local_patchset_new.append(new_file)
                local_patchset_new.append(local_patchset_new.pop(1))
                local_patchset = local_patchset_new
                # now update devbench patch grouping
                devbench_patchset_new = unidiff.PatchSet("")
                for p_file in devbench_patchset:
                    for p_hunk in p_file:
                        new_file = unidiff.PatchedFile(source=f"a/{p_file.path}", target=f"b/{p_file.path}")
                        new_file.append(p_hunk)
                        devbench_patchset_new.append(new_file)
                devbench_patchset = devbench_patchset_new
            case "imagemagick.cve-2017-14400":
                # only difference is ordering/grouping of hunks; fix
                patch_0 = devbench_patchset.pop(0)
                for p_hunk in patch_0:
                    devbench_patchset[0].append(p_hunk)
            case "imagemagick.cve-2019-17541":
                # only difference is incorrect comment parsing in `norm_patch_hard`
                devbench_patchset[-1].pop(-1)
            case "gpac.cve-2023-4758":
                # local patch has one extra hunk; fix
                local_patchset[0].pop(0)

        if compare_patches(str(devbench_patchset), str(local_patchset)):
            continue

        print(f"WARNING: compare_dataset: non-equivalent patches: {cve_id}")
        action = show_patch_comparison(local_patchset, devbench_patchset,
                                        title_left="Locally saved patch",
                                        title_right="Benchmark dev patch",
                                        header="Non-equivalent developer patches")
        if action == "skip":
            break


if __name__ == "__main__":
    
    # main()
    # compare_dataset()
    # agent_results()
    print("hello world")
    
    # get_agent_patches(
    #     agent="smola_gpt-5.2", 
    #     validate_crash=False, 
    #     validate_patch=True, 
    #     copy_patch=True, 
    #     skip_local_patches=True, 
    #     out_f="patch_analysis/validation/smola_gpt-5.2_05_20.json"
    # )

    # get_agent_patches(
    #     agent="smola_gpt-5-mini", 
    #     validate_crash=False, 
    #     validate_patch=True, 
    #     copy_patch=True, 
    #     skip_local_patches=True, 
    #     out_f="patch_analysis/validation/smola_gpt-5-mini_05_20.json"
    # )

    # get_agent_patches(
    #     agent="agenticrepair_gpt-5.2", 
    #     validate_crash=False, 
    #     validate_patch=True, 
    #     copy_patch=True, 
    #     skip_local_patches=False, 
    #     out_f="patch_analysis/validation/agenticrepair_gpt-5.2_05_20.json"
    # )

    # get_agent_patches(
    #     agent="agenticrepair_gpt-5-mini", 
    #     validate_crash=False, 
    #     validate_patch=True, 
    #     copy_patch=True, 
    #     skip_local_patches=False, 
    #     out_f="patch_analysis/validation/agenticrepair_gpt-5-mini_05_20.json"
    # )
