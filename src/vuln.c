/*
 * vuln.c -- objetivo vulnerable con privilegios de root.
 *
 * Binario setuid root deliberadamente débil:
 *   - sin canario de pila (-fno-stack-protector)
 *   - sin PIE (-no-pie): las direcciones de codigo son fijas
 *   - pila ejecutable (-z execstack)
 *
 * Lee del estandar entrada con read(), no con strcpy(): así el payload
 * puede llevar cualquier byte, incluidos ceros y saltos de linea.
 *
 * Compilado con: cc -m64 -O0 -no-pie -fno-stack-protector -z execstack
 * Instalado con: sudo chown root vuln && sudo chmod 4755 vuln
 */
#include <stdio.h>
#include <unistd.h>

/* Gadget "jmp *%rsp": salta a lo que haya justo debajo del puntero de
 * retorno. Al ser binario -no-pie, su direccion es fija y el exploit la
 * conoce tras extraerla con objdump en tiempo de compilacion. */
__attribute__((noinline, used))
void gadget_jmp_rsp(void)
{
    __asm__ volatile("jmp *%rsp");
}

static void vulnerable(const char *nota)
{
    char buf[64];

    if (nota != NULL)
        printf("[vuln] nota: %s\n", nota);

    /* El desbordamiento: 1024 bytes dentro de un buffer de 64. */
    ssize_t n = read(0, buf, sizeof(buf) + 960);
    (void)n;

    printf("[vuln] leidos %zu bytes\n", (size_t)n);
}

int main(int argc, char **argv)
{
    /* El setuid ya nos da euid 0; esto lo deja tambien explicito. */
    setgid(0);
    setuid(0);
    vulnerable(argv[1]);
    return 0;
}