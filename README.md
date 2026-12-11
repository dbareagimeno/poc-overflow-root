# poc-overflow-root

POC de **desbordamiento de pila (buffer overflow)** para **escalada de
privilegios a root** en Linux x86_64 (Ubuntu, kernel 5.x+), con payload
**polimorfico** y técnicas para dificultar deteccion por antivirus.

## Que hace

1. `vuln` es un binario **setuid root** con un `read(0, buf, 1024)` en un
   buffer de 64 bytes: overflow trivial.
2. `exploit` genera un payload que sobrescribe la direccion de retorno con
   la direccion de un gadget `jmp *%rsp` (extraida del propio binario).
3. Al saltar al gadget, la ejecucion continua al payload, que monta la ruta
   (`/bin/ls` por defecto) byte a byte en la pila y lanza `execve`.
4. Como `vuln` es setuid root, el proceso efectivo ya es root: el payload
   obtiene un shell/utilidad con privilegios de root.

El payload es **distinto en cada ejecucion** (clave XOR + codigo del stub +
relleno al azar) y el binario del generador cambia en cada compilacion
(codigo muerto aleatorio). Esto rompe firmas estaticas de antivirus.

## Uso

```sh
make                 # compila vuln y exploit (junk nuevo en cada build)
sudo make install    # copia vuln a /usr/local/bin como setuid root (4755)

./build/exploit                       # usa ./vuln y ejecuta /bin/ls
./build/exploit /usr/local/bin/poc-vuln /usr/bin/id   # objetivo y ruta explicitos
```

Para probar la escalada sin ser root:

```sh
sudo -u nobody ./build/exploit /usr/local/bin/poc-vuln /usr/bin/id
```

## Verificacion

```sh
python3 tools/test_payload.py 300   # emula 300 payloads con unicorn (local)
```

No necesita Linux: emula instrucciones x86_64 con unicorn y valida el
ensamblado con capstone. En Linux real, la prueba end-to-end es lanzar el
exploit contra el binario.

## Estructura

```
src/vuln.c            objetivo setuid root con el overflow
src/exploit.c         generador del payload polimorfico
tools/mutate.py       generador de codigo muerto (junk.c)
tools/extract_layout.py   extrae el offset del overflow del binario
tools/test_payload.py     verificacion con unicorn + capstone
Makefile              build, install, test
decisiones.md         porques de cada decision de diseño
```

## Notas de codificacion

El payload usa solo codificaciones de instrucciones verificadas con
unicorn/capstone (ver `decisiones.md`, seccion "Invariantes de codificacion").
El offset del overflow y la direccion del gadget se **extraen del binario**
(`build/layout.h`, `build/gadget.h`), no se asumen: el gcc real colo el
buffer en `rbp-0x50` con slack, asi que el offset real (88) difiere del
asumido (72).