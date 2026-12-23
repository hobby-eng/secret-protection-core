"""Independent NFKD reference for generated public Unicode strings."""

import random
import subprocess
import sys
import time
import unicodedata


def examples():
    rng = random.Random(76)
    alphabet = (
        "Aa09 +-ÅäÅ①가힣한ｶﾞひらがな𝔸ﬁﬃÉÇ"
        "\u00a0\u2126\u212a\u0300\u0301\u0327\u0315\u0345\u0334"
        "\u3099\u309a\u1100\u1161\u11a8\u1e9b\u1f82\ufb01"
    )
    yield ""
    yield "A\u0315\u0300\u0327\u0301B"
    yield "\u0345\u0327\u0300" * 12
    while True:
        yield "".join(rng.choices(alphabet, k=rng.randint(1, 48)))


def main(binary):
    deadline = time.monotonic() + 17.0
    print(f"Python Unicode {unicodedata.unidata_version}, seed 76", flush=True)
    count = 0
    with subprocess.Popen([binary], stdin=subprocess.PIPE) as check:
        with check.stdin as stream:
            for sample in examples():
                if time.monotonic() >= deadline or count == 250000:
                    break
                expected = unicodedata.normalize("NFKD", sample)
                stream.write(f"{sample}\t{expected}\n".encode("utf-8"))
                count += 1
        if check.wait() != 0 or count < 3:
            raise RuntimeError("reference comparison did not complete")
    print(f"{count} cases supplied")


if __name__ == "__main__":
    main(sys.argv[1])
