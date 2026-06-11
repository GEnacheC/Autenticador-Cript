"""
Autenticador de Arquivos SHA256
================================
Ferramenta para calcular e verificar hashes SHA256 de arquivos.
Implementação do algoritmo do zero, sem uso de hashlib.

Uso:
  python autenticador.py calcular arquivo.txt
  python autenticador.py verificar arquivo.txt <hash-esperado>
  python autenticador.py gerar arq1.txt arq2.pdf -s checksums.sha256
  python autenticador.py checar checksums.sha256
  python autenticador.py demo
"""

import struct
import sys
import argparse
from pathlib import Path
from typing import List


# ---------------------------------------------------------------------------
# Constantes SHA256 (primeiros 32 bits da parte fracionária das raízes de
# primos: valores iniciais de hash H e constantes de rodada K)
# ---------------------------------------------------------------------------

_H_INICIAL = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
]

_K = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
    0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC,
    0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7,
    0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3,
    0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5,
    0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
]

_MASCARA32 = 0xFFFFFFFF


# ---------------------------------------------------------------------------
# Funções auxiliares de 32 bits
# ---------------------------------------------------------------------------

def _rotar_direita(x: int, n: int) -> int:
    """Rotação circular para a direita em 32 bits."""
    return ((x >> n) | (x << (32 - n))) & _MASCARA32


def _deslocar_direita(x: int, n: int) -> int:
    """Deslocamento lógico para a direita."""
    return (x >> n) & _MASCARA32


def _ch(x: int, y: int, z: int) -> int:
    """Função Escolha: se x então y, senão z."""
    return (x & y) ^ (~x & z) & _MASCARA32


def _maj(x: int, y: int, z: int) -> int:
    """Função Maioria: bit majoritário entre x, y e z."""
    return (x & y) ^ (x & z) ^ (y & z)


def _sigma_grande_0(x: int) -> int:
    return _rotar_direita(x, 2) ^ _rotar_direita(x, 13) ^ _rotar_direita(x, 22)


def _sigma_grande_1(x: int) -> int:
    return _rotar_direita(x, 6) ^ _rotar_direita(x, 11) ^ _rotar_direita(x, 25)


def _sigma_pequeno_0(x: int) -> int:
    return _rotar_direita(x, 7) ^ _rotar_direita(x, 18) ^ _deslocar_direita(x, 3)


def _sigma_pequeno_1(x: int) -> int:
    return _rotar_direita(x, 17) ^ _rotar_direita(x, 19) ^ _deslocar_direita(x, 10)


# ---------------------------------------------------------------------------
# Núcleo SHA256
# ---------------------------------------------------------------------------

def _aplicar_preenchimento(mensagem: bytes) -> bytes:
    """
    Aplica o preenchimento (padding) SHA256:
      1. Acrescenta o bit '1' (byte 0x80)
      2. Acrescenta zeros até o comprimento ser ≡ 56 (mod 64)
      3. Acrescenta o comprimento original em bits como inteiro de 64 bits big-endian
    """
    comprimento_bits = len(mensagem) * 8
    mensagem += b"\x80"
    while (len(mensagem) % 64) != 56:
        mensagem += b"\x00"
    mensagem += struct.pack(">Q", comprimento_bits)
    return mensagem


def calcular_sha256(dados: bytes) -> str:
    """
    Calcula o hash SHA256 de uma sequência de bytes.
    Retorna uma string hexadecimal de 64 caracteres.

    Etapas:
      1. Preenchimento da mensagem
      2. Processamento em blocos de 512 bits
      3. Agendamento de mensagem W (64 palavras de 32 bits)
      4. 64 rodadas de compressão
      5. Acumulação nos valores de hash
    """
    preenchida = _aplicar_preenchimento(dados)
    h0, h1, h2, h3, h4, h5, h6, h7 = _H_INICIAL[:]

    for inicio_bloco in range(0, len(preenchida), 64):
        bloco = preenchida[inicio_bloco: inicio_bloco + 64]

        # Agendamento: primeiras 16 palavras vêm direto do bloco
        W: List[int] = list(struct.unpack(">16I", bloco))

        # Palavras 16-63 derivadas das anteriores
        for t in range(16, 64):
            w = (
                _sigma_pequeno_1(W[t - 2])
                + W[t - 7]
                + _sigma_pequeno_0(W[t - 15])
                + W[t - 16]
            ) & _MASCARA32
            W.append(w)

        # Estado de trabalho
        a, b, c, d, e, f, g, h = h0, h1, h2, h3, h4, h5, h6, h7

        # 64 rodadas de compressão
        for t in range(64):
            T1 = (h + _sigma_grande_1(e) + _ch(e, f, g) + _K[t] + W[t]) & _MASCARA32
            T2 = (_sigma_grande_0(a) + _maj(a, b, c)) & _MASCARA32
            h = g; g = f; f = e
            e = (d + T1) & _MASCARA32
            d = c; c = b; b = a
            a = (T1 + T2) & _MASCARA32

        # Acumula no estado de hash
        h0 = (h0 + a) & _MASCARA32
        h1 = (h1 + b) & _MASCARA32
        h2 = (h2 + c) & _MASCARA32
        h3 = (h3 + d) & _MASCARA32
        h4 = (h4 + e) & _MASCARA32
        h5 = (h5 + f) & _MASCARA32
        h6 = (h6 + g) & _MASCARA32
        h7 = (h7 + h) & _MASCARA32

    digest = struct.pack(">8I", h0, h1, h2, h3, h4, h5, h6, h7)
    return digest.hex()


def calcular_sha256_arquivo(caminho: str) -> str:
    """Lê um arquivo em modo binário e retorna seu hash SHA256."""
    with open(caminho, "rb") as f:
        return calcular_sha256(f.read())


# ---------------------------------------------------------------------------
# Comandos da interface de linha de comando
# ---------------------------------------------------------------------------

def _cmd_calcular(args):
    """Exibe o hash SHA256 de um ou mais arquivos."""
    codigo_saida = 0
    for caminho in args.arquivos:
        p = Path(caminho)
        if not p.is_file():
            print(f"ERRO: arquivo não encontrado: {caminho}", file=sys.stderr)
            codigo_saida = 1
            continue
        print(f"{calcular_sha256_arquivo(caminho)}  {caminho}")
    sys.exit(codigo_saida)


def _cmd_verificar(args):
    """Verifica se o hash de um arquivo corresponde ao valor esperado."""
    caminho = args.arquivo
    esperado = args.hash_esperado.lower().strip()

    if len(esperado) != 64 or not all(c in "0123456789abcdef" for c in esperado):
        print("ERRO: hash inválido — deve ter 64 caracteres hexadecimais.", file=sys.stderr)
        sys.exit(2)

    if not Path(caminho).is_file():
        print(f"ERRO: arquivo não encontrado: {caminho}", file=sys.stderr)
        sys.exit(1)

    calculado = calcular_sha256_arquivo(caminho)

    if calculado == esperado:
        print(f"OK        {caminho}")
        print(f"Hash:     {calculado}")
        sys.exit(0)
    else:
        print(f"FALHA     {caminho}")
        print(f"Esperado: {esperado}")
        print(f"Calculado:{calculado}")
        sys.exit(1)


def _cmd_gerar(args):
    """Gera um arquivo de checksums .sha256 no formato padrão sha256sum."""
    saida = args.saida or "checksums.sha256"
    linhas = []

    for caminho in args.arquivos:
        p = Path(caminho)
        if not p.is_file():
            print(f"AVISO: ignorado (não encontrado): {caminho}", file=sys.stderr)
            continue
        h = calcular_sha256_arquivo(caminho)
        linha = f"{h}  {caminho}"
        linhas.append(linha)
        print(linha)

    if not linhas:
        print("ERRO: nenhum arquivo válido fornecido.", file=sys.stderr)
        sys.exit(1)

    with open(saida, "w", encoding="utf-8") as f:
        f.write("\n".join(linhas) + "\n")

    print(f"\nChecksums salvos em: {saida}")


def _cmd_checar(args):
    """Verifica múltiplos arquivos a partir de um arquivo .sha256."""
    arquivo_checksums = args.arquivo_sha256

    if not Path(arquivo_checksums).is_file():
        print(f"ERRO: arquivo de checksums não encontrado: {arquivo_checksums}", file=sys.stderr)
        sys.exit(1)

    ok = falha = ausente = 0

    with open(arquivo_checksums, "r", encoding="utf-8") as f:
        for num_linha, linha_bruta in enumerate(f, 1):
            linha = linha_bruta.strip()
            if not linha or linha.startswith("#"):
                continue
            partes = linha.split(None, 1)
            if len(partes) != 2:
                print(f"AVISO: linha {num_linha} inválida, ignorada.", file=sys.stderr)
                continue
            hash_armazenado, caminho = partes[0].lower(), partes[1].strip()
            if not Path(caminho).is_file():
                print(f"NAO ENCONTRADO  {caminho}")
                ausente += 1
                continue
            if calcular_sha256_arquivo(caminho) == hash_armazenado:
                print(f"OK              {caminho}")
                ok += 1
            else:
                print(f"FALHA           {caminho}")
                falha += 1

    print(f"\nResumo: {ok} OK, {falha} falha(s), {ausente} não encontrado(s)")
    sys.exit(1 if (falha or ausente) else 0)


def _cmd_demo(_args):
    """Demonstra o algoritmo com vetores de teste do NIST e compara com hashlib."""
    import hashlib

    vetores = [
        (b"",    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
         "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
    ]

    print("=" * 66)
    print("SHA256 — Implementação Educacional vs hashlib (vetores NIST)")
    print("=" * 66)

    todos_ok = True
    for msg, esperado in vetores:
        calculado = calcular_sha256(msg)
        hashlib_resultado = hashlib.sha256(msg).hexdigest()
        status_impl    = "OK" if calculado       == esperado         else "ERRO"
        status_hashlib = "OK" if hashlib_resultado == esperado       else "ERRO"
        if "ERRO" in (status_impl, status_hashlib):
            todos_ok = False
        rotulo = repr(msg) if len(msg) <= 10 else repr(msg[:10]) + "..."
        print(f"  Entrada   : {rotulo}")
        print(f"  Esperado  : {esperado}")
        print(f"  Esta impl.: {calculado}  [{status_impl}]")
        print(f"  hashlib   : {hashlib_resultado}  [{status_hashlib}]")
        print()

    print("=" * 66)
    print("Resultado:", "TODOS OS VETORES OK ✓" if todos_ok else "ERROS ENCONTRADOS ✗")


# ---------------------------------------------------------------------------
# Parser e ponto de entrada
# ---------------------------------------------------------------------------

def _construir_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="autenticador",
        description="Autenticador de integridade de arquivos usando SHA256",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
exemplos:
  Calcular hash:
    python autenticador.py calcular documento.pdf

  Verificar arquivo:
    python autenticador.py verificar documento.pdf abc123...

  Gerar arquivo de checksums:
    python autenticador.py gerar arq1.txt arq2.zip -s meus.sha256

  Checar múltiplos arquivos:
    python autenticador.py checar meus.sha256

  Demonstração com vetores NIST:
    python autenticador.py demo
""",
    )

    sub = parser.add_subparsers(dest="comando", metavar="COMANDO")
    sub.required = True

    # calcular
    p_calc = sub.add_parser("calcular", help="Calcular hash SHA256 de arquivo(s)")
    p_calc.add_argument("arquivos", nargs="+", metavar="ARQUIVO")

    # verificar
    p_verif = sub.add_parser("verificar", help="Verificar arquivo contra hash conhecido")
    p_verif.add_argument("arquivo", metavar="ARQUIVO")
    p_verif.add_argument("hash_esperado", metavar="HASH")

    # gerar
    p_ger = sub.add_parser("gerar", help="Gerar arquivo de checksums .sha256")
    p_ger.add_argument("arquivos", nargs="+", metavar="ARQUIVO")
    p_ger.add_argument("-s", "--saida", metavar="SAIDA",
                       help="Nome do arquivo de saída (padrão: checksums.sha256)")

    # checar
    p_chec = sub.add_parser("checar", help="Verificar arquivos a partir de um .sha256")
    p_chec.add_argument("arquivo_sha256", metavar="ARQUIVO.sha256")

    # demo
    sub.add_parser("demo", help="Demonstrar algoritmo com vetores NIST")

    return parser


def main():
    parser = _construir_parser()
    args = parser.parse_args()
    {
        "calcular":  _cmd_calcular,
        "verificar": _cmd_verificar,
        "gerar":     _cmd_gerar,
        "checar":    _cmd_checar,
        "demo":      _cmd_demo,
    }[args.comando](args)


if __name__ == "__main__":
    main()
