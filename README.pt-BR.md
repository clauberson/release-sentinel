# Release Sentinel

![Release Sentinel](assets/banner.svg)

[English](README.md) · **Português (Brasil)** · [Roadmap](docs/ROADMAP.md) · [Arquitetura](docs/ARCHITECTURE.md) · [Esquema de evidência](docs/EVIDENCE_SCHEMA.md) · [Manifestos de checksum](docs/CHECKSUM_MANIFEST.md) · [Inventários SBOM](docs/SBOM_INVENTORY.md) · [ADR-002](docs/ADR-002-verification-adapters.md) · [Política de evidência](docs/EVIDENCE_POLICY.md) · [Scanners de vulnerabilidade](docs/VULNERABILITY_SCANNERS.md)

**Estado: fundação experimental, pré-release.** Não constitui garantia de segurança para produção.

Ferramenta de integridade de releases e verificação da cadeia de suprimentos baseada em evidências.

## Disponível nesta etapa

Verificar SHA-256 de um artefato local informado explicitamente contra um digest confiável fornecido pelo usuário, conferir cada entrada de um subconjunto documentado de SHA256SUMS dentro de uma raiz informada explicitamente, comparar dois inventários SPDX/CycloneDX JSON documentados ou consumir evidência de assinatura/proveniência gravada sob uma raiz de confiança explícita. Um modo de política avalia verificações obrigatórias e imprime um relatório rastreável em JSON ou Markdown; resultados mockados de vulnerabilidades são avaliados sob política explícita de frescor e severidade. Leitura em fluxo, resultado pass/fail/unknown e código de saída não zero em falhas.

## Executar

Python 3.11+; sem dependências externas de runtime.

```sh
git clone https://github.com/clauberson/release-sentinel.git
cd release-sentinel
python3 -m release_sentinel examples/artifact.txt --sha256 $(sha256sum examples/artifact.txt | cut -d ' ' -f 1)
python3 -m unittest discover -s tests -v
```

Para verificar um manifesto, informe explicitamente a raiz dos artefatos:

```sh
python3 -m release_sentinel --manifest SHA256SUMS --root examples
```

Para comparar dois inventários SBOM:

```sh
python3 -m release_sentinel --sbom-before antigo.spdx.json --sbom-after novo.cyclonedx.json
```

Para consumir evidência de verificação gravada (sem executar criptografia):

```sh
python3 -m release_sentinel --evidence evidence.json --trust-root 'oidc:issuer=https://accounts.example.com;identity=release@example.com'
```

Para avaliar verificações obrigatórias e emitir um relatório para CI:

```sh
python3 -m release_sentinel --policy policy.json --format markdown > relatorio.md
```

Para avaliar resultados mockados de vulnerabilidades sob política explícita:

```sh
python3 -m release_sentinel --vuln-findings findings.json --max-db-age-hours 48 --blocking-severity high
```

Comportamento esperado: JSON com `schema_version`, `status`, `expected_sha256` e `actual_sha256`; saída `0` em pass (`match`), `1` em fail (`mismatch`), `2` em unknown (evidência ausente ou inválida, ou erro da ferramenta). Consulte o [esquema de evidência](docs/EVIDENCE_SCHEMA.md) para o contrato fail-closed.

## Limitações

Digest igual comprova somente igualdade com a referência fornecida, não autenticidade, proveniência ou ausência de vulnerabilidades. O exemplo calcula o digest localmente só para demonstração; use uma referência independente confiável.

## Desenvolvimento e colaboração

Consulte o [roadmap](docs/ROADMAP.md), as [issues](https://github.com/clauberson/release-sentinel/issues), a [arquitetura](docs/ARCHITECTURE.md), a [política de segurança](SECURITY.md) e o [guia de contribuição](CONTRIBUTING.md). Utilize sistemas autorizados e exemplos sintéticos. Não publique credenciais nem informações confidenciais.

Licença [Apache-2.0](LICENSE).
