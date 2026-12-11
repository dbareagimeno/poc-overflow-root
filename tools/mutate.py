#!/usr/bin/env python3
"""
mutate.py -- genera codigo C basura aleatorio para el build.

Cada invocacion produce un junk.c distinto: funciones con nombres y
cuerpos aleatorios, almacenamientos muertos y predicates opacos.
El compilador no las elimina (son volatiles), asi que el binario
final cambia de hash en cada build. Esto es mutacion de compilacion;
la polimorfia del payload en si ocurre en tiempo de ejecucion (exploit.c).

Uso: python3 tools/mutate.py build/junk.c [semilla]
"""
import random
import sys

REGS = ["rax", "rbx", "rcx", "rdx", "r8", "r9", "r10", "r11"]


def rand_name(rng, prefix="j"):
    return f"{prefix}_{rng.randrange(1 << 24):07x}"


def rand_body(rng, lines):
    """Cuerpo muerto: calculos y almacenamientos que nadie lee."""
    a = rand_name(rng, "v")
    b = rand_name(rng, "v")
    lines.append(f"    volatile long {a} = {rng.randrange(-10**6, 10**6)};")
    lines.append(f"    volatile long {b} = {rng.randrange(-10**6, 10**6)};")
    op = rng.choice(["+", "-", "^", "*"])
    lines.append(f"    {a} {op}= {rng.randrange(1, 997)};")
    # predicado opaco: x*x siempre >= 0, el compilador no lo prueba
    lines.append(f"    if (({a} * {a} + {rng.randrange(1, 99)}) >= 0)")
    lines.append(f"        {b} ^= {a};")
    for _ in range(rng.randrange(1, 4)):
        lines.append(f"    {b} = {b} * {rng.randrange(3, 65535)} + {rng.randrange(1, 999)};")
    return a, b


def gen(seed=None):
    rng = random.Random(seed)
    lines = [
        "/* junk.c generado por tools/mutate.py -- no editar a mano */",
        "#include <stdint.h>",
        "#include <stdio.h>",
        "",
    ]
    n_funcs = rng.randrange(5, 13)
    names = []
    for _ in range(n_funcs):
        name = rand_name(rng)
        names.append(name)
        body = []
        rand_body(rng, body)
        lines.append(f"static void {name}(void) {{")
        lines.extend(body)
        lines.append("}")
        lines.append("")

    lines.append("void junk_init(void) {")
    for name in names:
        if rng.random() < 0.7:
            lines.append(f"    {name}();")
        else:
            # referencia sin llamada, para no perder la funcion
            lines.append(f"    if ((uintptr_t)&{name} == 0) puts(\"x\");")
    lines.append("}")
    lines.append("")
    # etiqueta de build aleatoria, visible en el binario
    # sin comillas ni backslash: el tag va dentro de un literal C
    alphabet = [c for c in map(chr, range(33, 127)) if c not in '"\\']
    tag = "".join(rng.choice(alphabet) for _ in range(rng.randrange(8, 24)))
    lines.append(f'const char *build_tag = "{tag}";')
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else None
    with open(sys.argv[1], "w") as f:
        f.write(gen(seed))
    print(f"junk generado en {sys.argv[1]}")