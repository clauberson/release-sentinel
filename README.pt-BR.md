# Release Sentinel

![Release Sentinel](assets/banner.svg)

[English](README.md) · **Português (Brasil)** · [Roadmap](docs/ROADMAP.md) · [Arquitetura](docs/ARCHITECTURE.md)

**Estado: fundação experimental, pré-release.** Não constitui garantia de segurança para produção.

Ferramenta de integridade de releases e verificação da cadeia de suprimentos baseada em evidências.

## Disponível nesta etapa

Verificar SHA-256 de um artefato local informado explicitamente contra um digest confiável fornecido pelo usuário, por leitura em fluxo e código de saída não zero em falhas.

## Executar

Python 3.11+; sem dependências externas de runtime.

```sh
git clone https://github.com/clauberson/release-sentinel.git
cd release-sentinel
python3 -m release_sentinel examples/artifact.txt --sha256 $(sha256sum examples/artifact.txt | cut -d ' ' -f 1)
python3 -m unittest discover -s tests -v
```

## Limitações

Digest igual comprova somente igualdade com a referência fornecida, não autenticidade, proveniência ou ausência de vulnerabilidades. O exemplo calcula o digest localmente só para demonstração; use uma referência independente confiável.

## Desenvolvimento e colaboração

Consulte o [roadmap](docs/ROADMAP.md), as [issues](https://github.com/clauberson/release-sentinel/issues), a [arquitetura](docs/ARCHITECTURE.md), a [política de segurança](SECURITY.md) e o [guia de contribuição](CONTRIBUTING.md). Utilize sistemas autorizados e exemplos sintéticos. Não publique credenciais nem informações confidenciais.

Licença [Apache-2.0](LICENSE).
