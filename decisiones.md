# Decisiones de diseño

POC de buffer overflow para escalada de privilegios a root, con payload
polimorfico. Documento de porques: lo que no se reconstruye mirando el codigo.

## El objetivo: setuid root + gadget de salto a la pila

**Decision:** un binario `vuln` con `setuid root` (4755) y un gadget
`jmp *%rsp` de direccion fija, extraido en tiempo de compilacion.

**Porque:** el overflow es trivial (read de 1024 bytes en un buffer de 64).
Lo interesting es el payload. Con un gadget `jmp *%rsp` no hace falta
conocer la direccion del payload (esta en la pila, se salta alli mismo).
Eso elimina la variable mas inestable: la direccion absoluta.

**Porque no** Return-Oriented Programming (ROP) con cadenas de gadgets:
mas realista, pero anade complejidad que no aporta a lo que quiero probar
(polimorfismo + escalada). Queda como extension natural.

## Polimorfismo en dos niveles

**Decision:** dos fuentes de variacion, independientes:

1. **Compilacion** (`tools/mutate.py`): genera `build/junk.c` con codigo
   muerto aleatorio (junk, predicados opacos, variable `volatile`). El
   binario del exploit cambia de bytes en cada `make`.
2. **Tiempo de ejecucion** (`src/exploit.c`): el payload se genera con RNG
   (xorshift mezclado con tiempo, PID y direccion de memoria). Cada
   ejecucion produce bytes distintos.

**Porque los dos:** la mutacion de compilacion cambia el "contenedor"
(codigo del generador); la de ejecucion cambia el "contenido" (payload).
Un antivirus que detecte solo uno, no detecta el conjunto.

**Porque no** un unico nivel: seria detectable si el analista fija las
demas variables. Los dos niveles fuerzan a mirar el comportamento, no la
 firma estatica.

## Descodificador XOR in situ

**Decision:** el payload viaja cifrado con una clave XOR. Un stub (code
pequeno al inicio del payload) lo descifra byte a byte en la propia pila y
salta alli.

**Porque:** la firma estatica del payload cambia en cada ejecucion (clave
aleatoria + codigo de descodificacion aleatorio). El bytes "blandos" del
execve quedan cifrados hasta el ultimo momento.

**Porque XOR y no otra cosa:** es una instruccion simple de codificar sin
cruzadas de registros, y suficiente para romper firmas. No busca
seguridad, busca que no coincida con una firma conocida.

**Porque la clave nunca es 0** (`key = rnd8() | 1`): con clave 0 el XOR no
haria nada y el payload viaria en claro.

## El offset se extrae del binario, no se asume

**Decision:** `tools/extract_layout.py` localiza la llamada a `read@plt`,
rastrea hacia atras el `lea -0xNN(%rbp)` que prepara el buffer, y calcula
`OFFSET_RIP = 0xNN + 8`. Escribe `build/layout.h` con `OFFSET_RIP`.

**Porque:** al principio asumí 72 (80 de buffer + 8 de RIP). El gcc real
alo el buffer en `rbp-0x50` (80 bytes) con 16 bytes de slack, asi que el
offset real era 88. El payload estatico con 72 peta. Extraerlo del
desensamblado lo hace robusto ante cambios de compilador o alineamiento.

**Porque no** hardcodear: se rompe en cuanto cambia el compilador o las
flags. El gadget (`GADGET_ADDR`) se extrae igual (`build/gadget.h`).

## Invariantes de codificacion (lo que costu depurar)

Estas codificaciones son las que **unicorn y capstone aceptan**. No son las
unicas posibles, pero si las que verifique:

- **REX.R es el registro FUENTE, REX.B es el de destino.** Error repetido:
  `49 31 c0` parece "xor r8, r8" pero es `xor r8, rax` (fuente rax). Para
  zero r8 con REX.W hace falta `4d 31 c0` (REX.R=1). Este bug solo peta en
  hardware real porque unicorn deja los registros a cero (ver "Bug del
  registro basura" abajo).
- **`movabs` con registro ampliado:** r8=`49 b8`, r9=`49 b9`, r10=`49 ba`,
  r11=`49 bb` (REX.W + B; el opcode base es `b8+r`).
- **Grupo `80 /r ib`** (XOR r/m8, imm8): ADD=/0, OR=/1, ADC=/2, SBB=/3,
  AND=/4, SUB=/5, **XOR=/6**, CMP=/7. `xor r10b, imm8` = `41 80 f2 ib`.
  Confundir /6 con /3 da `sbb` (rompe el descodificado) y con /7 da `cmp`.
- **`mov r8d, 0` inmediato** (`4c c7 c0 ...`) no lo soportaba unicorn; se
  sustituye por XOR.
- La longitud declarada en `emit()` debe ser exactamente la del literal.

## Verificacion: unicorn + capstone local, hardware real por SSH

**Decision:** dos capas de verificacion:

1. **Local (macOS arm64):** `tools/test_payload.py` emula el payload con
   **unicorn** y valida el ensamblado con **capstone** antes de emular.
   Comprueba que el syscall final es `execve(ruta, NULL, ...)`.
2. **Real (Linux x86_64 por SSH):** ejecucion end-to-end del exploit contra
   el binario real.

**Porque las dos:** unicorn emula x86_64 en cualquier host, pero no ve el
contexto real (registros con basura, pila con datos). El hardware real es
la verdad ultima.

**Porque unicorn inicializa registros con basura** (desde el bug que encontre):
si deja los registros a cero, un payload que depende de que un registro este
a cero pasa el test y peta en real. Basura obliga a inicializar todo.

## Bug del registro basura (caja de Pandora)

**Sintoma:** el exploit funcionaba 37/50 veces con pipe, pero 0/50 con el
mismo payload por fichero. unicorn daba 300/300.

**Causa:** el stub hacia `xor r8, rax` (codificacion `49 31 c0`) para "zero
r8", creyendo que zero el indice. En unicorn rax vale 0 (registro no
inicializado), asi que r8 quedaba a cero por accidente. En hardware real rax
lleva la basura de `read`/`printf`, r8 queda con basura, el descodificador
leeria en la direccion equivocada y saltaria a bytes cifrados.

**Fix:** `4d 31 c0` (`xor r8, r8`, REX.R=1). Verificado 200/200 en real y
300/300 local con registros de basura.

**Leccion:** un emulador que no reproduce el estado inicial de las
registros miente. O inicializar todo explicitamente, o rellenar basura en
el test. hice las dos.

## Tecnicas anti-antivirus aplicadas

- **Polimorfismo de ejecucion:** payload distinto en cada corrida (clave XOR
  + codigo del stub al azar + relleno aleatorio).
- **Mutacion de compilacion:** `junk.c` cambia el binario del generador.
- **Cadena de bytes inusual:** codificaciones con REX multipli, grupos /r
  con reg campos no obvios, saltos relativos.
- **Payload cifrado en reposo:** el execve solo existe descifrado en la pila.
- **Sin cadenas literales visibles:** la ruta (`/bin/ls`) se monta byte a
  byte con `push`/`movabs`, no aparece como string en el binario.
- **Sin syscall table obvia:** el numero de syscall (59) se carga con
  `push`/`pop` o XOR, no como inmediato obvious.

**Porque no** mas tecnicas (encriptacion por capas, API unhashing, etc.):
esto es un POC. Las de aqui rompen firmas estaticas simples, que es el
objetivo. Mas seria overengineering.

## Lo que se decidio NO hacer

- **No ROP:** add complejidad sin probar el polimorfismo.
- **No evitar NX/ASLR de verdad:** el objetivo lleva execstack a
  proposito; pelearse con ello taparia el overflow.
- **No usar posiciones absolutas de payload:** el gadget `jmp *%rsp` las
  elimina; usarlas anadiria una variable mas.
- **No hardcodear el offset:** se extrae del binario (fallo real con 72 vs 88).

## Estado de verificacion

- Local (unicorn+capstone): 300/300 payloads, 300 variantes distintas.
- Real (Linux x86_64, host `datacenter`): 200/200 ejecuciones con execve
  correcto. Offset real extraido: 88. Gadget real: `0x40116a`.
- **Escalada a root real: confirmada.** Instalé `vuln` como setuid root
  (4755) y lo lance como `nobody` (no-root): `id` devolvio
  `uid=0(root) gid=0(root) groups=0(root),65534(nobody)`. El grupo
  `nobody` confirma que arranco sin privilegios y los gana por el setuid.