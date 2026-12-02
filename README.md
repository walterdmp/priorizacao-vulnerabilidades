# Priorização de correções de vulnerabilidades

Trabalho final da disciplina de Ciência de Dados do Bacharelado em Sistemas de Informação do IFSULDEMINAS, Campus Machado (2026).

Uma equipe de TI não consegue corrigir todas as vulnerabilidades que afetam os seus sistemas. O projeto usa dados reais de 2022 a 2025 para testar uma heurística gulosa (risco por hora) que escolhe, a cada mês, quais itens do inventário atualizar com as horas disponíveis. O risco tem três versões: só a gravidade, a gravidade vezes o EPSS e a gravidade vezes o atraso em relação ao prazo de correção. A heurística é comparada com a solução exata, com o critério "maior nota CVSS primeiro" e com a fila "mais antigo primeiro", em dois cenários: uma instituição de ensino e uma empresa de médio porte.

**Dashboard:** https://priorizacao-vulnerabilidades.streamlit.app/

## Como rodar o dashboard

```
pip install -r requirements.txt
streamlit run app.py
```

## Estrutura

| Caminho | Conteúdo |
|---|---|
| `app.py` | Dashboard em Streamlit |
| `notebooks/01_coleta.ipynb` | Download da NVD, do KEV e do EPSS |
| `notebooks/02_limpeza_transformacao.ipynb` | Limpeza, transformação e montagem das bases dos cenários |
| `notebooks/03_modelagem.ipynb` | Simulação das estratégias e métricas |
| `dados/coleta/` | Tabelas montadas na coleta |
| `dados/inventario_*.csv` | Inventários dos dois cenários (hipotéticos, montados pelo grupo) |
| `dados/base_*.csv` | Uma linha por vulnerabilidade e item, com o risco calculado |
| `dados/epss_mensal.csv.gz` | EPSS de cada vulnerabilidade em cada mês de decisão |
| `dados/resultados_*.csv` | Resultados das simulações |
| `relatorio/` | Relatório do trabalho em PDF |

Os arquivos brutos (cerca de 177 MB) não estão no repositório. O notebook de coleta baixa tudo de novo na pasta `dados/brutos/`.

## Fontes de dados

- NVD (NIST), pelo espelho em JSON da FKIE-CAD: https://github.com/fkie-cad/nvd-json-data-feeds (versão de 30/11/2026)
- Catálogo KEV da CISA: https://github.com/cisagov/kev-data (versão de 28/11/2026)
- EPSS da FIRST: https://www.first.org/epss/ (arquivos diários de 01/02/2022 a 01/01/2026)

Os inventários, a criticidade, a exposição e as horas de cada item são estimativas do grupo.

## Integrantes

- Emily Ferreira
- Linicker Ostroski
- Rafael Rabelo
- Walter Dias
