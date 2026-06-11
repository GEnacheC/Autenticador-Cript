"""
Testes automatizados — Autenticador de Arquivos SHA256
=======================================================
Execução:
    pip install pytest
    pytest testes.py -v
"""

import hashlib
import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from autenticador import calcular_sha256, calcular_sha256_arquivo, _aplicar_preenchimento


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def arquivo_padrao(tmp_path):
    """Arquivo temporário com conteúdo conhecido."""
    conteudo = b"Autenticador de arquivos - Criptografia"
    p = tmp_path / "teste.txt"
    p.write_bytes(conteudo)
    return p, conteudo


@pytest.fixture
def arquivo_vazio(tmp_path):
    p = tmp_path / "vazio.bin"
    p.write_bytes(b"")
    return p


@pytest.fixture
def arquivo_grande(tmp_path):
    """Arquivo maior que um bloco SHA256 (> 64 bytes)."""
    conteudo = b"Z" * 10_000
    p = tmp_path / "grande.bin"
    p.write_bytes(conteudo)
    return p, conteudo


# ---------------------------------------------------------------------------
# Vetores de teste NIST
# ---------------------------------------------------------------------------

VETORES_NIST = [
    (b"",
     "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    (b"abc",
     "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
     "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
]


class TestVetoresNIST:
    """Verifica conformidade com os vetores de teste oficiais do NIST."""

    @pytest.mark.parametrize("mensagem,esperado", VETORES_NIST)
    def test_vetores_nist(self, mensagem, esperado):
        assert calcular_sha256(mensagem) == esperado

    def test_compativel_com_hashlib(self):
        dados = b"Verificador SHA256 - Criptografia Aplicada 2026"
        assert calcular_sha256(dados) == hashlib.sha256(dados).hexdigest()

    def test_dados_binarios(self):
        dados = bytes(range(256))
        assert calcular_sha256(dados) == hashlib.sha256(dados).hexdigest()

    def test_dados_repetitivos_grandes(self):
        dados = b"repetir" * 1_000
        assert calcular_sha256(dados) == hashlib.sha256(dados).hexdigest()


# ---------------------------------------------------------------------------
# Testes de arquivo
# ---------------------------------------------------------------------------

class TestArquivo:
    def test_hash_corresponde_ao_hashlib(self, arquivo_padrao):
        p, conteudo = arquivo_padrao
        esperado = hashlib.sha256(conteudo).hexdigest()
        assert calcular_sha256_arquivo(str(p)) == esperado

    def test_formato_saida_64_hex(self, arquivo_padrao):
        p, _ = arquivo_padrao
        resultado = calcular_sha256_arquivo(str(p))
        assert len(resultado) == 64
        assert all(c in "0123456789abcdef" for c in resultado)

    def test_arquivo_vazio_hash_conhecido(self, arquivo_vazio):
        esperado = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        assert calcular_sha256_arquivo(str(arquivo_vazio)) == esperado

    def test_arquivo_grande(self, arquivo_grande):
        p, conteudo = arquivo_grande
        assert calcular_sha256_arquivo(str(p)) == hashlib.sha256(conteudo).hexdigest()

    def test_arquivos_diferentes_hashes_diferentes(self, tmp_path):
        a = tmp_path / "a.txt"
        b = tmp_path / "b.txt"
        a.write_bytes(b"conteudo A")
        b.write_bytes(b"conteudo B")
        assert calcular_sha256_arquivo(str(a)) != calcular_sha256_arquivo(str(b))

    def test_determinismo(self, tmp_path):
        """O mesmo conteúdo deve sempre produzir o mesmo hash."""
        c1 = tmp_path / "c1.txt"
        c2 = tmp_path / "c2.txt"
        c1.write_bytes(b"identico")
        c2.write_bytes(b"identico")
        assert calcular_sha256_arquivo(str(c1)) == calcular_sha256_arquivo(str(c2))

    def test_efeito_avalanche(self, tmp_path):
        """Uma mudança de 1 bit deve gerar um hash completamente diferente."""
        original = tmp_path / "orig.bin"
        modificado = tmp_path / "mod.bin"
        original.write_bytes(b"hello world")
        modificado.write_bytes(b"hello World")   # apenas 'w' → 'W'
        assert calcular_sha256_arquivo(str(original)) != calcular_sha256_arquivo(str(modificado))


# ---------------------------------------------------------------------------
# Testes de preenchimento (padding)
# ---------------------------------------------------------------------------

class TestPreenchimento:
    @pytest.mark.parametrize("comprimento", [0, 1, 55, 56, 63, 64, 65, 127, 128])
    def test_multiplo_de_64(self, comprimento):
        """O resultado do preenchimento deve ser sempre múltiplo de 64 bytes."""
        msg = b"x" * comprimento
        preenchida = _aplicar_preenchimento(msg)
        assert len(preenchida) % 64 == 0, (
            f"comprimento {comprimento}: padding resultou em {len(preenchida)} bytes"
        )

    def test_comprimento_codificado_em_bits(self):
        """Os últimos 8 bytes devem codificar o comprimento original em bits."""
        msg = b"abc"
        preenchida = _aplicar_preenchimento(msg)
        bits_armazenados = struct.unpack(">Q", preenchida[-8:])[0]
        assert bits_armazenados == len(msg) * 8

    def test_byte_separador(self):
        """O byte imediatamente após a mensagem deve ser 0x80."""
        msg = b"teste"
        preenchida = _aplicar_preenchimento(msg)
        assert preenchida[len(msg)] == 0x80


# ---------------------------------------------------------------------------
# Ciclo completo: gerar → checar
# ---------------------------------------------------------------------------

class TestCicloCompleto:
    def test_gerar_e_checar(self, tmp_path):
        """Gera um arquivo .sha256 e verifica todos os arquivos registrados."""
        arquivos = []
        for i, conteudo in enumerate([b"alfa", b"beta", b"gama"]):
            f = tmp_path / f"arq{i}.txt"
            f.write_bytes(conteudo)
            arquivos.append(str(f))

        caminho_sha256 = str(tmp_path / "checksums.sha256")
        linhas = [f"{calcular_sha256_arquivo(fp)}  {fp}" for fp in arquivos]

        with open(caminho_sha256, "w") as fh:
            fh.write("\n".join(linhas) + "\n")

        with open(caminho_sha256) as fh:
            for linha in fh:
                linha = linha.strip()
                if not linha:
                    continue
                hash_armazenado, caminho = linha.split(None, 1)
                assert calcular_sha256_arquivo(caminho.strip()) == hash_armazenado

    def test_adulteracao_detectada(self, tmp_path):
        """Modificar o arquivo deve alterar o hash, detectando a adulteração."""
        f = tmp_path / "doc.txt"
        f.write_bytes(b"conteudo original")
        hash_original = calcular_sha256_arquivo(str(f))

        f.write_bytes(b"conteudo ALTERADO")
        hash_alterado = calcular_sha256_arquivo(str(f))

        assert hash_original != hash_alterado
