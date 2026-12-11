#!/usr/bin/env python3
"""
extract_layout.py -- saca el offset del desbordamiento del binario vuln.

El offset (bytes desde el inicio del buffer hasta la direccion de retorno
salvada) depende de como el compilador alinee la pila. En vez de suponerlo,
se extrae del desensamblado:

  1. Se busca la llamada a read@plt (la lectura que se desborda).
  2. Se rastrea hacia atras hasta el `lea -0xNN(%rbp), %reg` que carga la
     direccion del buffer en %rsi (el segundo argumento de read).
  3. buf esta en rbp-0xNN. La direccion de retorno salvada esta en rbp+8
     (push %rbp al prologo). Logo: OFFSET = 0xNN + 8.

Escribe build/layout.h con:
    #define OFFSET_RIP <valor>

Uso: extract_layout.py <binario> <salida.h>
"""
import re
import subprocess
import sys


def disasm(path):
    return subprocess.run(["objdump", "-d", path], capture_output=True,
                          text=True).stdout


def find_read_call_offset(text):
    """Devuelve la direccion de la llamada a read@plt, o None."""
    m = re.search(r"^\s*([0-9a-f]+):.*call.*<read@plt>", text, re.M)
    return int(m.group(1), 16) if m else None


def find_buffer_lea(text, call_addr):
    """Busca hacia atras el lea que carga el buffer (rsp -> rsi -> read)."""
    # Patron: lea -0xNN(%rbp), %reg  (buf en la pila, bajo rbp)
    pat = re.compile(r"lea\s+-0x([0-9a-f]+)\(%rbp\),%r([a-z0-9]+)")
    best = None
    for line in text.splitlines():
        m = re.match(r"\s*([0-9a-f]+):", line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        if addr >= call_addr:
            break  # solo nos interesa lo anterior a la llamada
        lm = pat.search(line)
        if lm:
            best = (addr, int(lm.group(1), 16), lm.group(2))
    return best


def main():
    if len(sys.argv) != 3:
        sys.exit(f"uso: {sys.argv[0]} <binario> <salida.h>")
    binary, out = sys.argv[1], sys.argv[2]

    text = disasm(binary)
    call = find_read_call_offset(text)
    if call is None:
        sys.exit("no se encontro la llamada a read@plt")

    lea = find_buffer_lea(text, call)
    if lea is None:
        sys.exit("no se encontro el lea del buffer (layout inesperado)")

    _, disp, _reg = lea
    offset = disp + 8  # buf en rbp-disp; direccion de retorno en rbp+8

    with open(out, "w") as f:
        f.write(f"/* generado por tools/extract_layout.py -- no editar */\n")
        f.write(f"#define OFFSET_RIP {offset}U\n")
    print(f"layout: buf en rbp-0x{disp:x}, OFFSET_RIP={offset}")


if __name__ == "__main__":
    main()