"""THE product name. One constant, one place (ICD I-7).

The product is Post-Quantum Boxcar (short form "Boxcar"); the repository and
image name is the value below. Every label, header, log field, image tag, CLI
prog and doc template reads PRODUCT_NAME from here. To rename: change the one
string below, nothing else. The test tests/conformance/test_registry.py
(test_name_constant_only, check C14) fails if the name is hard-coded anywhere
else in sidecar/.

This file has no imports so that any python3, and the sed in
sidecar/product-name.sh, can read it without the sidecar's runtime.
"""

PRODUCT_NAME = "post-quantum-boxcar"

# Everything below is DERIVED. Do not put a literal name here.
IMAGE_NAME = PRODUCT_NAME                      # container image repository name
CERTGEN_IMAGE_NAME = PRODUCT_NAME + "-certgen"  # demo-only PKI helper image
CLI_PROG = PRODUCT_NAME                        # argparse prog, --version prefix
PROBE_PROG = PRODUCT_NAME + "-probe"
DEMO_PROJECT = PRODUCT_NAME + "-demo"          # docker compose project name
SYSTEMD_UNIT = PRODUCT_NAME + "@.service"      # S6 (I-7)


def derived() -> dict:
    return {"PRODUCT_NAME": PRODUCT_NAME, "IMAGE_NAME": IMAGE_NAME, "CERTGEN_IMAGE_NAME": CERTGEN_IMAGE_NAME,
            "CLI_PROG": CLI_PROG, "PROBE_PROG": PROBE_PROG, "DEMO_PROJECT": DEMO_PROJECT,
            "SYSTEMD_UNIT": SYSTEMD_UNIT}


if __name__ == "__main__":
    import sys
    want = sys.argv[1:] or ["PRODUCT_NAME"]
    d = derived()
    for k in want:
        print(d[k])
