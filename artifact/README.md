# CensorLab — PoPETs 2027 artifact

Artifact for **"CensorLab: A Testbed for Censorship Experimentation"**
(Proceedings on Privacy Enhancing Technologies, 2027, issue 2).

The artifact is this repository: CensorLab, its documentation and its
experiment pipeline (`experiments/`), plus the material in this directory.
[`ARTIFACT-APPENDIX.md`](../ARTIFACT-APPENDIX.md) at the repository root is the
artifact appendix: requirements, setup, every experiment with its expected
result, limitations.

| path | content |
|------|---------|
| [`scripts/`](scripts) | `check_env.sh`, `smoke_test.sh`, `build_images.sh`, `reproduce.sh` (runs everything) and `compare.py` (compares regenerated numbers with the paper's) |
| [`expected/results.tex`](expected/results.tex) | the 4 182 generated macros the paper was typeset from — every number in the paper |
| [`expected/reference-compare.txt`](expected/reference-compare.txt) | the authors' reference run of `reproduce.sh` on the paper's machine: its `compare.txt` |
| [`data/11_resilience_matrix/`](data/11_resilience_matrix) | the Shadowsocks, obfs4 and Snowflake captures of the resilience study |
| [`paper/`](paper) | the paper |

The paper's numbers were produced at commit `4279dbf`; the commits after it
add only the appendix and this directory (`git diff --stat 4279dbf HEAD -- src
experiments demos docker flake.nix flake.lock` prints nothing).

## Quick start

```bash
git clone --recurse-submodules https://github.com/SPIN-UMass/censorlab.git
cd censorlab
artifact/scripts/check_env.sh        # Nix or Docker?  disk, cpu, docker group
artifact/scripts/smoke_test.sh       # builds the environment, runs one scenario (~1 min + build)
artifact/scripts/reproduce.sh        # every experiment, then compares with the paper (~3 h)
artifact/scripts/reproduce.sh --quick   # reduced scale (~45 min)
```

`reproduce.sh` writes `artifact/runs/<timestamp>/{reproduce.log,results.tex,compare.txt}`.
Individual experiments: `artifact/scripts/reproduce.sh --only pcap`, `--only 06`, … (see
`artifact/scripts/reproduce.sh --help` and the appendix).

Everything runs either natively through Nix (`nix develop .#experiments`,
every tool version pinned by `flake.lock`) or in Docker
(`docker/Dockerfile`, which runs the same Nix environment inside a
container).  Experiments 06, 10 and 11 run CensorLab in the path of live
traffic between containers and need Docker in either case.

Documentation of CensorLab itself: <https://censorlab.cs.umass.edu/>
(getting started, PyCL and CensorLang reference, configuration).

## License

GPL-3.0 (same as CensorLab); see [`LICENSE`](../LICENSE).  The USTC-TFC2016 and
ISCXVPN2016 background datasets are not redistributed here; see the appendix.
