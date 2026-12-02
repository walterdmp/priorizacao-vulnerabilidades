from datetime import datetime
import pandas as pd
import plotly.express as px
import streamlit as st

st.set_page_config(page_title='Priorização de correções de vulnerabilidades', page_icon=':material/security:', layout='wide')

estrategias_todas = ['Guloso (gravidade)', 'Guloso (gravidade x EPSS)', 'Guloso (gravidade x atraso)', 'Ótimo do mês', 'CVSS primeiro', 'Mais antigo primeiro']
cores = {
    'Guloso (gravidade)': 'dodgerblue',
    'Guloso (gravidade x EPSS)': 'darkorange',
    'Guloso (gravidade x atraso)': 'mediumpurple',
    'Ótimo do mês': 'lightseagreen',
    'CVSS primeiro': 'gold',
    'Mais antigo primeiro': 'hotpink',
}
ordem_gravidade = ['NONE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
cores_gravidade = {'NONE': 'gray', 'LOW': 'lightskyblue', 'MEDIUM': 'gold', 'HIGH': 'darkorange', 'CRITICAL': 'red'}
horas_padrao = {'Instituição de ensino': 32, 'Empresa': 40}
arquivos = {'Instituição de ensino': 'ensino', 'Empresa': 'empresa'}
url_kev = 'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.csv'


@st.cache_data
def carregar_cenarios():
    bases = {}
    inventarios = {}
    for cenario in arquivos:
        bases[cenario] = pd.read_csv('dados/base_' + arquivos[cenario] + '.csv', parse_dates=['publicado', 'primeira_decisao', 'data_kev'])
        inventarios[cenario] = pd.read_csv('dados/inventario_' + arquivos[cenario] + '.csv')
    return bases, inventarios


@st.cache_data
def carregar_resultados():
    resumo = pd.read_csv('dados/resultados_resumo.csv')
    mensal = pd.read_csv('dados/resultados_mensais.csv', parse_dates=['data_decisao'])
    return resumo, mensal


@st.cache_data
def carregar_panorama():
    publicadas = pd.read_csv('dados/nvd_publicadas_por_mes.csv')
    publicadas['ano'] = publicadas['mes_publicacao'].str[:4].astype(int)
    cves = pd.read_csv('dados/coleta/nvd_cves.csv.gz', usecols=['cve', 'publicado', 'status'])
    cves = cves[cves['status'] != 'Rejected'].copy()
    cves['publicado'] = pd.to_datetime(cves['publicado'])
    kev = pd.read_csv('dados/coleta/kev.csv')
    kev['dateAdded'] = pd.to_datetime(kev['dateAdded'])
    kev_periodo = kev.merge(cves, left_on='cveID', right_on='cve')
    kev_periodo['dias'] = (kev_periodo['dateAdded'] - kev_periodo['publicado'].dt.normalize()).dt.days
    kev_periodo['ano'] = kev_periodo['publicado'].dt.year
    limpeza = pd.read_csv('dados/resumo_limpeza.csv')
    return publicadas, kev_periodo, limpeza


@st.cache_data(ttl=3600)
def buscar_kev_atual():
    try:
        kev = pd.read_csv(url_kev)
        origem = 'ao vivo, buscado no GitHub da CISA às ' + datetime.now().strftime('%H:%M de %d/%m/%Y')
    except Exception:
        kev = pd.read_csv('dados/coleta/kev.csv')
        origem = 'cópia da coleta de 30/11/2026 (o site da CISA não respondeu)'
    kev['dateAdded'] = pd.to_datetime(kev['dateAdded'])
    return kev, origem


def formatar(numero, casas=0):
    if casas == 0:
        return format(int(round(numero)), ',').replace(',', '.')
    return str(round(numero, casas)).replace('.', ',')


def datas_de_atualizacao(plano, item):
    datas = []
    for i in range(len(plano)):
        escolhidos = str(plano['itens_escolhidos'].iloc[i]).split(' | ')
        if item in escolhidos:
            datas.append(plano['data_decisao'].iloc[i])
    return datas


def data_da_correcao(primeira_decisao, datas):
    for data in datas:
        if data >= primeira_decisao:
            return data
    return pd.NaT


bases, inventarios = carregar_cenarios()
resumo, mensal = carregar_resultados()
publicadas, kev_periodo, limpeza = carregar_panorama()

st.sidebar.header('Painel de controle', divider='blue')
cenario = st.sidebar.radio('Cenário', ['Instituição de ensino', 'Empresa'])

with st.sidebar.expander('Parâmetros do cenário', icon=':material/tune:', expanded=True):
    st.caption('Valores estimados pelo grupo, e não dados reais. Mude para ver o efeito.')
    horas_mes = st.select_slider('Horas da equipe por mês', options=[16, 24, 32, 40, 48, 64], value=horas_padrao[cenario])
    custo_hora = st.number_input('Custo da hora da equipe (R$)', min_value=0.0, value=100.0, step=10.0)

with st.sidebar.expander('Estratégias', icon=':material/checklist:', expanded=True):
    estrategias = st.multiselect('Estratégias nos gráficos', estrategias_todas, default=estrategias_todas)
    destaque = st.selectbox('Estratégia em destaque', estrategias_todas)

with st.sidebar.expander('Filtros', icon=':material/filter_alt:'):
    with st.form('filtros'):
        anos = st.slider('Ano de publicação das CVEs', 2022, 2025, (2022, 2025))
        gravidades = st.multiselect('Gravidade', ordem_gravidade, default=ordem_gravidade)
        st.form_submit_button('Aplicar filtros')

with st.sidebar.expander('Detalhamento', icon=':material/search:'):
    item = st.selectbox('Item do inventário', sorted(inventarios[cenario]['item']))
    mostrar_dados = st.checkbox('Mostrar a base de dados do cenário')
    mostrar_dicionario = st.checkbox('Mostrar o dicionário de dados')

if len(estrategias) == 0:
    estrategias = [destaque]
if len(gravidades) == 0:
    gravidades = ordem_gravidade

base = bases[cenario]
inventario = inventarios[cenario]
resultados = resumo[(resumo['cenario'] == cenario) & (resumo['horas_mes'] == horas_mes)].set_index('estrategia')
escolhida = resultados.loc[destaque]
referencia = resultados.loc['CVSS primeiro']
plano = mensal[(mensal['cenario'] == cenario) & (mensal['horas_mes'] == horas_mes) & (mensal['estrategia'] == destaque)]

st.header('Priorização de correções de vulnerabilidades', divider='blue')
st.write('Uma equipe de TI não consegue corrigir todas as vulnerabilidades que afetam os seus sistemas. Este painel mostra o tamanho do problema com dados reais de 2022 a 2025 e compara, mês a mês, formas de escolher o que corrigir primeiro.')

abas = st.tabs(['Panorama real', 'Simulação', 'Plano do mês', 'Itens e CVEs', 'Monitoramento', 'Sobre os dados'])

with abas[0]:
    st.subheader('Vulnerabilidades publicadas de ' + str(anos[0]) + ' a ' + str(anos[1]), divider='gray')
    st.caption('Os números desta aba vêm direto da NVD e do catálogo KEV da CISA, sem nenhuma suposição do grupo.')
    filtro = publicadas[(publicadas['ano'] >= anos[0]) & (publicadas['ano'] <= anos[1]) & publicadas['severidade'].isin(gravidades)]
    kev_filtro = kev_periodo[(kev_periodo['ano'] >= anos[0]) & (kev_periodo['ano'] <= anos[1])]
    dias_periodo = (pd.Timestamp(str(anos[1]) + '-12-31') - pd.Timestamp(str(anos[0]) + '-01-01')).days + 1
    total = filtro['cves'].sum()
    criticas = filtro[filtro['severidade'] == 'CRITICAL']['cves'].sum()
    colunas = st.columns(4)
    colunas[0].metric('CVEs publicadas', formatar(total))
    colunas[1].metric('Média por dia', formatar(total / dias_periodo, 1))
    if total > 0:
        colunas[2].metric('Críticas', formatar(criticas / total * 100, 1) + '%')
    colunas[3].metric('Usadas em ataques (KEV)', formatar(len(kev_filtro)))

    grafico = px.bar(filtro, x='mes_publicacao', y='cves', color='severidade', color_discrete_map=cores_gravidade, category_orders={'severidade': ordem_gravidade}, labels={'mes_publicacao': 'Mês de publicação', 'cves': 'CVEs publicadas', 'severidade': 'Gravidade'}, title='CVEs publicadas por mês e gravidade')
    st.plotly_chart(grafico)
    st.write('O volume cresce todo ano. Uma parte do aumento a partir de 2024 vem do kernel Linux, que passou a publicar uma CVE para cada correção de segurança.')

    st.subheader('Quanto tempo uma falha leva para ser atacada', divider='gray')
    faixas = pd.cut(kev_filtro['dias'], bins=[-100000, 0, 30, 90, 365, 100000], labels=['até o dia da publicação', '1 a 30 dias', '31 a 90 dias', '91 a 365 dias', 'mais de 1 ano'])
    contagem = faixas.value_counts(sort=False).reset_index()
    contagem.columns = ['tempo até entrar no KEV', 'falhas']
    colunas = st.columns([2, 1])
    grafico = px.bar(contagem, x='tempo até entrar no KEV', y='falhas', title='Dias entre a publicação da CVE e a entrada no KEV')
    grafico.update_traces(marker_color='dodgerblue')
    colunas[0].plotly_chart(grafico)
    if len(kev_filtro) > 0:
        colunas[1].metric('Mediana', formatar(kev_filtro['dias'].median()) + ' dias')
        ate_publicacao = (kev_filtro['dias'] <= 0).sum()
        colunas[1].metric('Atacadas até o dia da publicação', formatar(ate_publicacao / len(kev_filtro) * 100, 1) + '%')
        colunas[1].caption('Essas falhas já estavam sendo atacadas quando foram divulgadas. Nenhuma forma de priorizar correções resolve esse caso.')

with abas[1]:
    st.subheader(cenario + ' com ' + str(horas_mes) + ' horas por mês', divider='gray')
    st.caption('Teste com o passado: as vulnerabilidades, as notas, o EPSS e os ataques são reais. O inventário, as horas e a criticidade são parâmetros do cenário, estimados pelo grupo. Os números abaixo são da estratégia em destaque.')
    colunas = st.columns(3)
    diferenca = escolhida['risco_pendente_medio'] - referencia['risco_pendente_medio']
    colunas[0].metric('Risco pendente médio', formatar(escolhida['risco_pendente_medio']), delta=formatar(diferenca) + ' vs CVSS primeiro', delta_color='inverse', help='Média do risco que sobrou no fim de cada mês.')
    if pd.notna(escolhida['pct_otimo_medio']):
        colunas[1].metric('Resultado do ótimo', formatar(escolhida['pct_otimo_medio'], 2) + '%', help='Risco eliminado pelo guloso dividido pelo da solução exata, nas mesmas opções de cada mês.')
    else:
        colunas[1].metric('Resultado do ótimo', 'não se aplica')
    colunas[2].metric('KEV corrigidas a tempo', str(int(escolhida['kev_a_tempo'])) + ' de ' + str(int(escolhida['kev_possiveis'])), delta=str(int(escolhida['kev_a_tempo'] - referencia['kev_a_tempo'])) + ' vs CVSS primeiro', help='Falhas que entraram no KEV depois da primeira decisão possível e tiveram todos os itens afetados corrigidos antes disso.')
    colunas = st.columns(3)
    colunas[0].metric('SLA de críticas e altas', formatar(escolhida['sla_cumprido_pct'], 1) + '%', delta=formatar(escolhida['sla_cumprido_pct'] - referencia['sla_cumprido_pct'], 1) + ' pontos vs CVSS primeiro', help='Prazo de 15 dias para críticas e 30 para altas, contado da publicação.')
    colunas[1].metric('Maior espera de um item', str(int(escolhida['maior_espera_meses'])) + ' meses', help='Maior número de meses seguidos em que um item com pendências ficou sem ser atualizado. Item: ' + escolhida['item_mais_esperando'] + '.')
    colunas[2].metric('Custo médio por mês', 'R$ ' + formatar(escolhida['horas_usadas_media'] * custo_hora))
    st.caption('O custo é a média de horas usadas por mês (' + formatar(escolhida['horas_usadas_media'], 1) + ') vezes o custo da hora informado na barra lateral, que é só um valor de exemplo.')

    meses = mensal[(mensal['cenario'] == cenario) & (mensal['horas_mes'] == horas_mes) & mensal['estrategia'].isin(estrategias)]
    grafico = px.line(meses, x='data_decisao', y='risco_pendente', color='estrategia', color_discrete_map=cores, labels={'data_decisao': 'Decisão', 'risco_pendente': 'Risco pendente', 'estrategia': 'Estratégia'}, title='Risco que sobrou depois de cada decisão')
    st.plotly_chart(grafico)
    st.write('Quanto mais baixa a linha, menos risco ficou aberto depois da decisão do mês.')

    comparacao = resultados.loc[estrategias].reset_index()
    comparacao['% do KEV a tempo'] = (comparacao['kev_a_tempo'] / comparacao['kev_possiveis'] * 100).round(1)
    grafico = px.bar(comparacao, x='% do KEV a tempo', y='estrategia', orientation='h', color='estrategia', color_discrete_map=cores, labels={'estrategia': ''}, title='Falhas do KEV corrigidas antes de entrar no catálogo')
    grafico.update_layout(showlegend=False)
    st.plotly_chart(grafico)
    st.write('O guloso pela gravidade adia itens com poucas falhas e atualização demorada, onde estão várias falhas usadas em ataques. O guloso com atraso dá mais peso às pendências atrasadas e chega nesses itens. Mude as horas na barra lateral para ver como os resultados mudam com mais ou menos tempo de equipe.')

    st.subheader('Tabela das estratégias', divider='gray')
    tabela = pd.DataFrame({
        'risco pendente médio': resultados['risco_pendente_medio'].round(0),
        'KEV a tempo': resultados['kev_a_tempo'].astype(int).astype(str) + ' de ' + resultados['kev_possiveis'].astype(int).astype(str),
        'dias de exposição KEV': resultados['dias_exposicao_kev'].astype(int),
        'SLA crít./alta (%)': resultados['sla_cumprido_pct'].round(1),
        'maior espera (meses)': resultados['maior_espera_meses'].astype(int),
        'item que mais esperou': resultados['item_mais_esperando'],
        '% do ótimo': resultados['pct_otimo_medio'].round(2),
    })
    st.dataframe(tabela.loc[estrategias])
    st.caption('Com decisões mensais, ' + formatar(escolhida['sla_possivel_pct'], 1) + '% das pendências críticas e altas poderiam cumprir o SLA. O resto já está fora do prazo na primeira decisão possível.')

with abas[2]:
    st.subheader('O que a estratégia ' + destaque + ' escolheu em cada mês', divider='gray')
    rotulos = []
    for data in plano['data_decisao']:
        rotulos.append(data.strftime('%m/%Y'))
    rotulo = st.select_slider('Mês da decisão', options=rotulos, value=rotulos[-1])
    linha = plano.iloc[rotulos.index(rotulo)]
    colunas = st.columns(4)
    colunas[0].metric('Horas usadas', str(int(linha['horas_usadas'])) + ' de ' + str(horas_mes))
    colunas[1].metric('Risco eliminado', formatar(linha['risco_eliminado']))
    colunas[2].metric('Risco que sobrou', formatar(linha['risco_pendente']))
    colunas[3].metric('Pendências que sobraram', formatar(linha['pendencias']))
    escolhidos = str(linha['itens_escolhidos']).split(' | ')
    st.dataframe(inventario[inventario['item'].isin(escolhidos)][['item', 'criticidade', 'exposicao', 'horas']], hide_index=True)
    st.write('A tabela mostra os itens que a estratégia mandou atualizar neste mês. Os outros itens com pendências ficaram para o mês seguinte.')

with abas[3]:
    st.subheader('Inventário do cenário', divider='gray')
    st.caption('Inventário hipotético, montado pelo grupo com softwares comuns no ambiente. Criticidade, exposição e horas são estimativas do grupo.')
    st.dataframe(inventario, hide_index=True)

    st.subheader(item, divider='gray')
    datas = datas_de_atualizacao(plano, item)
    do_item = base[base['item'] == item].copy()
    corrigidas = []
    for primeira_decisao in do_item['primeira_decisao']:
        corrigidas.append(data_da_correcao(primeira_decisao, datas))
    do_item['corrigida_em'] = corrigidas
    do_item = do_item[(do_item['publicado'].dt.year >= anos[0]) & (do_item['publicado'].dt.year <= anos[1]) & do_item['severidade'].isin(gravidades)]
    linha_inventario = inventario[inventario['item'] == item].iloc[0]
    colunas = st.columns(5)
    colunas[0].metric('CVEs no filtro', formatar(len(do_item)))
    colunas[1].metric('No KEV', formatar(do_item['na_kev'].sum()))
    colunas[2].metric('Criticidade', str(linha_inventario['criticidade']))
    colunas[3].metric('Exposição', linha_inventario['exposicao'])
    colunas[4].metric('Horas para atualizar', str(linha_inventario['horas']))
    st.write('Com a estratégia ' + destaque + ' e ' + str(horas_mes) + ' horas por mês, este item foi atualizado em ' + str(len(datas)) + ' dos 48 meses.')

    if len(do_item) > 0:
        do_item['situação'] = 'pendente no fim'
        do_item.loc[do_item['corrigida_em'].notna(), 'situação'] = 'corrigida'
        mostrar = do_item.sort_values(['na_kev', 'risco'], ascending=False)
        mostrar['publicado'] = mostrar['publicado'].dt.strftime('%d/%m/%Y')
        mostrar['data_kev'] = mostrar['data_kev'].dt.strftime('%d/%m/%Y').fillna('')
        mostrar['corrigida_em'] = mostrar['corrigida_em'].dt.strftime('%d/%m/%Y').fillna('')
        mostrar = mostrar[['cve', 'publicado', 'severidade', 'nota', 'risco', 'na_kev', 'data_kev', 'situação', 'corrigida_em']]
        mostrar.columns = ['cve', 'publicada em', 'gravidade', 'nota', 'risco', 'no KEV', 'entrou no KEV', 'situação', 'corrigida em']
        st.dataframe(mostrar, hide_index=True)
        st.caption('A coluna "corrigida em" mostra quando a estratégia em destaque atualizou o item depois da publicação da CVE. As falhas do KEV aparecem primeiro.')
    else:
        st.write('Nenhuma CVE do item com os filtros escolhidos.')

with abas[4]:
    st.subheader('Catálogo KEV atualizado', divider='gray')
    kev_atual, origem = buscar_kev_atual()
    st.caption('Fonte: ' + origem + '. A busca é refeita a cada hora.')
    hoje = pd.Timestamp.today().normalize()
    recentes = kev_atual[kev_atual['dateAdded'] >= hoje - pd.Timedelta(days=30)].copy()
    fabricantes = []
    for produtos in inventario['produtos_cpe']:
        for par in produtos.split(';'):
            fabricantes.append(par.split(':')[0])
    recentes['fabricante no inventário'] = recentes['vendorProject'].str.lower().isin(fabricantes)
    colunas = st.columns(3)
    colunas[0].metric('Falhas no catálogo', formatar(len(kev_atual)))
    colunas[1].metric('Entraram nos últimos 30 dias', formatar(len(recentes)))
    colunas[2].metric('De fabricantes do inventário', formatar(recentes['fabricante no inventário'].sum()))
    recentes = recentes.sort_values('dateAdded', ascending=False)
    recentes['dateAdded'] = recentes['dateAdded'].dt.strftime('%d/%m/%Y')
    recentes = recentes[['dateAdded', 'cveID', 'vendorProject', 'product', 'vulnerabilityName', 'fabricante no inventário']]
    recentes.columns = ['entrou em', 'cve', 'fabricante', 'produto', 'falha', 'fabricante no inventário']
    st.dataframe(recentes, hide_index=True)
    st.write('Na prática, a equipe acompanharia esta lista toda semana: uma falha nova no KEV de um fabricante do inventário deveria ir para o topo da fila, mesmo fora do ciclo mensal. A comparação é feita pelo nome do fabricante, então serve como alerta, e não como confirmação de que a versão instalada é afetada.')

with abas[5]:
    st.subheader('O que é dado real e o que é parâmetro', divider='gray')
    st.markdown('''
| Informação | Origem | Tipo |
|---|---|---|
| Vulnerabilidades, datas, notas CVSS e produtos afetados | NVD (NIST), pelo espelho da FKIE-CAD, versão de 30/11/2026 | Dado real |
| Falhas usadas em ataques e data de entrada no catálogo | KEV (CISA), versão de 28/11/2026 | Dado real, usado só na avaliação |
| Probabilidade de ataque no dia de cada decisão | EPSS (FIRST), 48 arquivos diários | Dado real |
| Softwares de cada inventário | Escolhidos pelo grupo | Parâmetro do cenário |
| Criticidade, exposição e horas de cada item | Estimados pelo grupo | Parâmetro do cenário |
| Horas da equipe por mês e custo da hora | Escolhidos na barra lateral | Parâmetro do cenário |
| Prazos de SLA | CISA BOD 19-02 (críticas 15 dias, altas 30), PCI DSS (médias 90) e grupo (baixas 180) | Política de referência |
''')

    st.subheader('Como os dados foram tratados', divider='gray')
    st.write('Etapas feitas nos notebooks do repositório: coleta (01), limpeza e transformação (02) e modelagem (03). O painel só lê os arquivos que os notebooks salvaram. A tabela abaixo é a verificação de antes e depois da limpeza, gerada pelo notebook 02.')
    st.dataframe(limpeza, hide_index=True)
    st.markdown('''
**Risco de cada vulnerabilidade:** pontos da gravidade (crítica 10, alta 5, média 2, baixa 0,5) x criticidade do item (1 a 3) x exposição (2 se o item fica na internet e a falha pode ser explorada pela rede, 1 nos outros casos). Na versão 2, esse valor é multiplicado pelo EPSS do dia da decisão. Na versão 3, depois que o prazo do SLA vence, cada mês de atraso soma 1 ao multiplicador do risco.

**Heurística:** todo mês, os itens com pendências são ordenados pelo risco somado dividido pelas horas para atualizar, e escolhidos nessa ordem enquanto houver horas (guloso de Dantzig, 1957). Uma atualização corrige todas as pendências do item.
''')

    if mostrar_dicionario:
        st.subheader('Dicionário de dados', divider='gray')
        st.markdown('''
| Coluna | Descrição |
|---|---|
| cve | Código da vulnerabilidade |
| item | Item do inventário afetado |
| fabricante, produto | Nome no padrão CPE que ligou a CVE ao item |
| origem | NVD (produto do CPE) ou CNA (produto informado pelo fabricante, para CVEs que a NVD não analisou) |
| publicado | Data de publicação na NVD |
| primeira_decisao | Primeiro dia do mês seguinte à publicação, quando a equipe pode decidir |
| nota, severidade, vetor, versao_cvss | Nota CVSS, gravidade, de onde a falha pode ser explorada e versão do CVSS usada |
| nota_imputada | Verdadeiro quando a CVE não tinha nota e foi considerada MEDIUM |
| pontos | Gravidade em pontos (encoding ordinal) |
| criticidade, exposicao, horas | Parâmetros do item no inventário |
| fator_exposicao | 2 se o item fica na internet e o vetor é NETWORK, senão 1 |
| risco | pontos x criticidade x fator de exposição |
| epss_inicial, faixa_epss | EPSS na primeira decisão e a faixa dele |
| na_kev, data_kev, ransomware | Se a CVE está no KEV, quando entrou e se foi usada por ransomware |
| explorada_antes_da_decisao | Já estava no KEV antes da primeira decisão possível |
| prazo_sla_dias, data_limite_sla | Prazo da política de correção e a data-limite |
''')

    if mostrar_dados:
        st.subheader('Base de dados do cenário', divider='gray')
        st.dataframe(base, hide_index=True)

    st.caption('Trabalho final de Ciência de Dados, IFSULDEMINAS Campus Machado, 2026. Emily Ferreira, Linicker Ostroski, Rafael Rabelo e Walter Dias.')
