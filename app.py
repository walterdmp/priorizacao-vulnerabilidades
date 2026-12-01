from datetime import datetime
import pandas as pd
import plotly.express as px
import streamlit as st

st.set_page_config(page_title='Priorização de correções de vulnerabilidades', page_icon=':material/security:', layout='wide')

ordem_estrategias = ['Guloso (gravidade)', 'Guloso (gravidade x EPSS)', 'Ótimo do mês', 'CVSS primeiro', 'Mais antigo primeiro']
cores = {
    'Guloso (gravidade)': 'dodgerblue',
    'Guloso (gravidade x EPSS)': 'darkorange',
    'Ótimo do mês': 'lightseagreen',
    'CVSS primeiro': 'gold',
    'Mais antigo primeiro': 'hotpink',
}
cores_gravidade = {'NONE': 'gray', 'LOW': 'lightskyblue', 'MEDIUM': 'gold', 'HIGH': 'darkorange', 'CRITICAL': 'red'}
ordem_gravidade = ['NONE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
horas_padrao = {'Instituição de ensino': 32, 'Empresa': 40}
arquivos_base = {'Instituição de ensino': 'dados/base_ensino.csv', 'Empresa': 'dados/base_empresa.csv'}
arquivos_inventario = {'Instituição de ensino': 'dados/inventario_ensino.csv', 'Empresa': 'dados/inventario_empresa.csv'}
url_kev = 'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.csv'


@st.cache_data
def carregar_bases():
    datas = ['publicado', 'primeira_decisao', 'data_kev', 'data_limite_sla']
    bases = {}
    for cenario in arquivos_base:
        bases[cenario] = pd.read_csv(arquivos_base[cenario], parse_dates=datas)
    return bases


@st.cache_data
def carregar_inventarios():
    inventarios = {}
    for cenario in arquivos_inventario:
        inventarios[cenario] = pd.read_csv(arquivos_inventario[cenario])
    return inventarios


@st.cache_data
def carregar_epss():
    epss = pd.read_csv('dados/epss_mensal.csv.gz', parse_dates=['data_decisao'])
    por_data = {}
    for data, grupo in epss.groupby('data_decisao'):
        por_data[data] = grupo.set_index('cve')['epss']
    return por_data


@st.cache_data
def carregar_resultados():
    resumo = pd.read_csv('dados/resultados_resumo.csv')
    mensal = pd.read_csv('dados/resultados_mensais.csv', parse_dates=['data_decisao'])
    mensal['ano_publicacao'] = (mensal['data_decisao'] - pd.DateOffset(months=1)).dt.year
    escala = pd.read_csv('dados/teste_escala.csv')
    return resumo, mensal, escala


@st.cache_data
def carregar_panorama():
    publicadas = pd.read_csv('dados/nvd_publicadas_por_mes.csv')
    publicadas['ano'] = publicadas['mes_publicacao'].str[:4].astype(int)
    cves = pd.read_csv('dados/coleta/nvd_cves.csv.gz', usecols=['cve', 'publicado', 'status'])
    cves = cves[cves['status'] != 'Rejected'].copy()
    cves['publicado'] = pd.to_datetime(cves['publicado'])
    kev = pd.read_csv('dados/coleta/kev.csv')
    kev['dateAdded'] = pd.to_datetime(kev['dateAdded'])
    kev_periodo = kev.merge(cves[['cve', 'publicado']], left_on='cveID', right_on='cve')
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


def montar_opcoes(pendentes, coluna_valor):
    opcoes = pendentes.groupby('item').agg(
        valor=(coluna_valor, 'sum'),
        horas=('horas', 'first'),
        maior_nota=('nota', 'max'),
        pendencias=('cve', 'count'),
        mais_antiga=('publicado', 'min'),
    )
    opcoes['maior_nota'] = opcoes['maior_nota'].fillna(0)
    opcoes = opcoes.reset_index()
    return opcoes


def escolher_na_ordem(opcoes_ordenadas, horas_mes):
    escolhidos = []
    sobra = horas_mes
    for i in range(len(opcoes_ordenadas)):
        custo = opcoes_ordenadas['horas'].iloc[i]
        if custo <= sobra:
            escolhidos.append(opcoes_ordenadas['item'].iloc[i])
            sobra = sobra - custo
    return escolhidos


def escolher_guloso(opcoes, horas_mes):
    opcoes = opcoes.copy()
    opcoes['razao'] = opcoes['valor'] / opcoes['horas']
    opcoes = opcoes.sort_values('razao', ascending=False, kind='stable')
    return escolher_na_ordem(opcoes, horas_mes)


def escolher_cvss(opcoes, horas_mes):
    opcoes = opcoes.sort_values(['maior_nota', 'pendencias'], ascending=False, kind='stable')
    return escolher_na_ordem(opcoes, horas_mes)


def escolher_antigo(opcoes, horas_mes):
    opcoes = opcoes.sort_values('mais_antiga', kind='stable')
    return escolher_na_ordem(opcoes, horas_mes)


def escolher_otimo(opcoes, horas_mes):
    n = len(opcoes)
    tabela = []
    for i in range(n + 1):
        tabela.append([0] * (horas_mes + 1))
    for i in range(1, n + 1):
        valor = opcoes['valor'].iloc[i - 1]
        custo = int(opcoes['horas'].iloc[i - 1])
        for h in range(horas_mes + 1):
            tabela[i][h] = tabela[i - 1][h]
            if custo <= h and tabela[i - 1][h - custo] + valor > tabela[i][h]:
                tabela[i][h] = tabela[i - 1][h - custo] + valor
    escolhidos = []
    h = horas_mes
    for i in range(n, 0, -1):
        if tabela[i][h] != tabela[i - 1][h]:
            escolhidos.append(opcoes['item'].iloc[i - 1])
            h = h - int(opcoes['horas'].iloc[i - 1])
    return escolhidos


def escolher(opcoes, horas_mes, estrategia):
    if estrategia == 'Ótimo do mês':
        return escolher_otimo(opcoes, horas_mes)
    if estrategia == 'CVSS primeiro':
        return escolher_cvss(opcoes, horas_mes)
    if estrategia == 'Mais antigo primeiro':
        return escolher_antigo(opcoes, horas_mes)
    return escolher_guloso(opcoes, horas_mes)


def coluna_do_valor(estrategia):
    if estrategia == 'Guloso (gravidade x EPSS)':
        return 'risco_epss'
    return 'risco'


def simular(base, horas_mes, estrategia):
    coluna_valor = coluna_do_valor(estrategia)
    base = base.copy()
    base['corrigido_em'] = pd.NaT
    for data in datas_decisao:
        pendentes = base[(base['primeira_decisao'] <= data) & base['corrigido_em'].isna()].copy()
        pendentes['risco_epss'] = pendentes['risco'] * pendentes['cve'].map(epss_por_data[data])
        opcoes = montar_opcoes(pendentes, coluna_valor)
        escolhidos = escolher(opcoes, horas_mes, estrategia)
        corrigidas = pendentes[pendentes['item'].isin(escolhidos)]
        base.loc[corrigidas.index, 'corrigido_em'] = data
    return base


@st.cache_data
def simular_cenario(cenario, horas_mes, estrategia):
    return simular(bases[cenario], horas_mes, estrategia)


def formatar(numero, casas=0):
    if casas == 0:
        return format(int(round(numero)), ',').replace(',', '.')
    return str(round(numero, casas)).replace('.', ',')


bases = carregar_bases()
inventarios = carregar_inventarios()
epss_por_data = carregar_epss()
datas_decisao = sorted(epss_por_data.keys())
resumo, mensal, escala = carregar_resultados()
publicadas, kev_periodo, limpeza = carregar_panorama()

st.sidebar.header('Painel de controle', divider='blue')
cenario = st.sidebar.selectbox('Cenário', ['Instituição de ensino', 'Empresa'])

with st.sidebar.expander('Parâmetros do cenário', icon=':material/tune:', expanded=True):
    st.caption('Valores estimados pelo grupo, e não dados reais. Mude para ver o efeito.')
    horas_mes = st.select_slider('Horas da equipe por mês', options=[16, 24, 32, 40, 48, 64], value=horas_padrao[cenario])
    custo_hora = st.number_input('Custo da hora da equipe (R$)', min_value=0.0, value=100.0, step=10.0)

with st.sidebar.expander('Estratégias', icon=':material/checklist:', expanded=True):
    estrategias = st.multiselect('Estratégias nos gráficos', ordem_estrategias, default=ordem_estrategias)
    destaque = st.selectbox('Estratégia em destaque', ordem_estrategias)
    versao_risco = st.radio('Risco mostrado nos gráficos', ['Gravidade', 'Gravidade x EPSS'], horizontal=True)

with st.sidebar.expander('Filtros', icon=':material/filter_alt:'):
    anos = st.slider('Ano de publicação das CVEs', 2022, 2025, (2022, 2025))
    gravidades = st.multiselect('Gravidade', ordem_gravidade, default=ordem_gravidade)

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
coluna_risco = 'risco_pendente'
if versao_risco == 'Gravidade x EPSS':
    coluna_risco = 'risco_epss_pendente'

st.header('Priorização de correções de vulnerabilidades', divider='blue')
st.write('Uma equipe de TI não consegue corrigir todas as vulnerabilidades que afetam os seus sistemas. Este painel mostra o tamanho do problema com dados reais de 2022 a 2025 e testa, mês a mês, qual forma de escolher o que corrigir deixa menos risco e protege melhor contra ataques reais.')

abas = st.tabs(['Panorama real', 'Simulação', 'Plano do mês', 'Itens e CVEs', 'Monitoramento', 'Sobre os dados'])

with abas[0]:
    st.subheader('Vulnerabilidades publicadas de ' + str(anos[0]) + ' a ' + str(anos[1]), divider='gray')
    st.caption('Os números desta aba vêm direto da NVD, do catálogo KEV da CISA e do EPSS da FIRST. Só a última parte usa o inventário do cenário escolhido, para olhar as CVEs que afetam esses softwares.')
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
    contagem = faixas.value_counts().reindex(['até o dia da publicação', '1 a 30 dias', '31 a 90 dias', '91 a 365 dias', 'mais de 1 ano']).reset_index()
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

    st.subheader('Gravidade e EPSS como sinais de ataque', divider='gray')
    unicas = base.drop_duplicates('cve')
    alto_no_kev = unicas[(unicas['faixa_epss'] == 'acima de 50%') & unicas['na_kev']]
    ainda_nao = unicas[~unicas['explorada_antes_da_decisao']]
    colunas = st.columns(3)
    colunas[0].metric('EPSS acima de 50% e no KEV', formatar(len(alto_no_kev)))
    colunas[1].metric('Destas, já atacadas antes da decisão', formatar(alto_no_kev['explorada_antes_da_decisao'].sum()))
    colunas[2].metric('CVEs ainda não atacadas na decisão', formatar(len(ainda_nao)))
    por_faixa = ainda_nao.groupby('faixa_epss').agg(cves=('cve', 'count'), no_kev=('na_kev', 'sum')).reindex(['até 1%', '1% a 10%', '10% a 50%', 'acima de 50%']).reset_index()
    por_faixa['% no KEV'] = (por_faixa['no_kev'] / por_faixa['cves'] * 100).round(1)
    por_gravidade = ainda_nao.groupby('severidade').agg(cves=('cve', 'count'), no_kev=('na_kev', 'sum')).reindex(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']).reset_index()
    por_gravidade['% no KEV'] = (por_gravidade['no_kev'] / por_gravidade['cves'] * 100).round(1)
    maximo = max(por_faixa['% no KEV'].max(), por_gravidade['% no KEV'].max()) * 1.2
    colunas = st.columns(2)
    grafico = px.bar(por_gravidade, x='severidade', y='% no KEV', title='Entraram no KEV depois da decisão, por gravidade', labels={'severidade': 'Gravidade (CVSS)', '% no KEV': '% das CVEs'}, hover_data=['cves', 'no_kev'])
    grafico.update_traces(marker_color='dodgerblue')
    grafico.update_yaxes(range=[0, maximo])
    colunas[0].plotly_chart(grafico)
    grafico = px.bar(por_faixa, x='faixa_epss', y='% no KEV', title='Entraram no KEV depois da decisão, por faixa de EPSS', labels={'faixa_epss': 'EPSS no dia da primeira decisão', '% no KEV': '% das CVEs'}, hover_data=['cves', 'no_kev'])
    grafico.update_traces(marker_color='darkorange')
    grafico.update_yaxes(range=[0, maximo])
    colunas[1].plotly_chart(grafico)
    st.write('O EPSS alto aparece quase sempre em falhas que já estavam sendo atacadas: ele reage ao ataque mais do que o antecipa. Os gráficos usam só as CVEs que ainda não tinham sido atacadas no dia da primeira decisão, ou seja, o que a equipe poderia prever naquele dia, e estão na mesma escala. Nesse caso nem a gravidade nem o EPSS separam bem as falhas que serão atacadas. Por isso, na simulação, o ganho do EPSS aparece mais na rapidez para corrigir falhas já exploradas do que em evitar o primeiro ataque.')

with abas[1]:
    st.subheader(cenario + ' com ' + str(horas_mes) + ' horas por mês', divider='gray')
    st.caption('Teste com o passado: as vulnerabilidades, as notas, o EPSS e os ataques são reais. O inventário, as horas e a criticidade são parâmetros do cenário, estimados pelo grupo.')
    linhas = resumo[(resumo['cenario'] == cenario) & (resumo['horas_mes'] == horas_mes)].set_index('estrategia')
    periodo = mensal[(mensal['cenario'] == cenario) & (mensal['horas_mes'] == horas_mes) & (mensal['ano_publicacao'] >= anos[0]) & (mensal['ano_publicacao'] <= anos[1])]
    risco_medio = periodo.groupby('estrategia')[coluna_risco].mean()
    escolhida = linhas.loc[destaque]
    referencia = linhas.loc['CVSS primeiro']

    colunas = st.columns(5)
    casas = 0
    if versao_risco == 'Gravidade x EPSS':
        casas = 1
    diferenca = risco_medio[destaque] - risco_medio['CVSS primeiro']
    colunas[0].metric('Risco pendente médio', formatar(risco_medio[destaque], casas), delta=formatar(diferenca, casas) + ' vs CVSS primeiro', delta_color='inverse', help='Média do risco que sobrou no fim de cada mês, no período do filtro.')
    if pd.notna(escolhida['pct_otimo_medio']):
        colunas[1].metric('Resultado do ótimo', formatar(escolhida['pct_otimo_medio'], 2) + '%', help='Risco eliminado pelo guloso dividido pelo da solução exata, nas mesmas opções de cada mês.')
    else:
        colunas[1].metric('Resultado do ótimo', 'não se aplica')
    colunas[2].metric('KEV corrigidas a tempo', str(int(escolhida['kev_a_tempo'])) + ' de ' + str(int(escolhida['kev_possiveis'])), delta=str(int(escolhida['kev_a_tempo'] - referencia['kev_a_tempo'])) + ' vs CVSS primeiro', help='Falhas que entraram no KEV depois da primeira decisão possível e tiveram todos os itens afetados corrigidos antes disso.')
    colunas[3].metric('SLA de críticas e altas', formatar(escolhida['sla_cumprido_pct'], 1) + '%', delta=formatar(escolhida['sla_cumprido_pct'] - referencia['sla_cumprido_pct'], 1) + ' pontos vs CVSS primeiro', help='Prazo de 15 dias para críticas e 30 para altas, contado da publicação.')
    colunas[4].metric('Custo médio por mês', 'R$ ' + formatar(escolhida['horas_usadas_media'] * custo_hora))
    st.caption('O risco pendente segue o filtro de anos. As falhas do KEV, o SLA e o custo são do período inteiro. O custo é a média de horas usadas por mês (' + formatar(escolhida['horas_usadas_media'], 1) + ') vezes o custo da hora informado na barra lateral, que é só um valor de exemplo.')

    selecao = periodo[periodo['estrategia'].isin(estrategias)]
    grafico = px.line(selecao, x='data_decisao', y=coluna_risco, color='estrategia', color_discrete_map=cores, category_orders={'estrategia': ordem_estrategias}, labels={'data_decisao': 'Decisão', coluna_risco: 'Risco pendente (' + versao_risco.lower() + ')', 'estrategia': 'Estratégia'}, title='Risco que sobrou depois de cada decisão')
    st.plotly_chart(grafico)
    st.write('Quanto mais baixa a linha, menos risco ficou aberto depois da decisão do mês. Troque o risco mostrado na barra lateral para ver a diferença entre medir só a gravidade e medir a gravidade vezes a chance de ataque.')

    comparacao = linhas.loc[estrategias].reset_index()
    comparacao['% do KEV a tempo'] = (comparacao['kev_a_tempo'] / comparacao['kev_possiveis'] * 100).round(1)
    colunas = st.columns(2)
    grafico = px.bar(comparacao, x='% do KEV a tempo', y='estrategia', orientation='h', color='estrategia', color_discrete_map=cores, category_orders={'estrategia': ordem_estrategias}, labels={'estrategia': ''}, title='Falhas do KEV corrigidas antes de entrar no catálogo', hover_data=['kev_a_tempo', 'kev_possiveis'])
    grafico.update_layout(showlegend=False)
    colunas[0].plotly_chart(grafico)
    grafico = px.bar(comparacao, x='dias_exposicao_kev', y='estrategia', orientation='h', color='estrategia', color_discrete_map=cores, category_orders={'estrategia': ordem_estrategias}, labels={'estrategia': '', 'dias_exposicao_kev': 'Dias somados'}, title='Dias com falhas sabidamente exploradas abertas')
    grafico.update_layout(showlegend=False)
    colunas[1].plotly_chart(grafico)
    dias_guloso = linhas.loc['Guloso (gravidade)', 'dias_exposicao_kev']
    dias_epss = linhas.loc['Guloso (gravidade x EPSS)', 'dias_exposicao_kev']
    st.write('O guloso pela gravidade tende a adiar itens com poucas falhas e atualização demorada (virtualização, e-mail, backup), onde estão várias falhas usadas em ataques. O EPSS costuma subir quando uma falha começa a ser atacada, então o guloso com EPSS tende a corrigir antes as falhas que já estão sendo exploradas. Neste cenário, com ' + str(horas_mes) + ' horas por mês, as falhas exploradas ficaram abertas por ' + formatar(dias_epss) + ' dias somados com o guloso com EPSS, contra ' + formatar(dias_guloso) + ' com o guloso pela gravidade.')

    st.subheader('E se a equipe tivesse mais ou menos horas?', divider='gray')
    sens = resumo[(resumo['cenario'] == cenario) & resumo['estrategia'].isin(estrategias)].copy()
    sens['% do KEV a tempo'] = (sens['kev_a_tempo'] / sens['kev_possiveis'] * 100).round(1)
    coluna_sens = 'risco_pendente_medio'
    if versao_risco == 'Gravidade x EPSS':
        coluna_sens = 'risco_epss_pendente_medio'
    colunas = st.columns(2)
    grafico = px.line(sens, x='horas_mes', y=coluna_sens, color='estrategia', markers=True, color_discrete_map=cores, category_orders={'estrategia': ordem_estrategias}, labels={'horas_mes': 'Horas por mês', coluna_sens: 'Risco pendente médio', 'estrategia': 'Estratégia'}, title='Risco pendente médio por horas da equipe')
    colunas[0].plotly_chart(grafico)
    grafico = px.line(sens, x='horas_mes', y='% do KEV a tempo', color='estrategia', markers=True, color_discrete_map=cores, category_orders={'estrategia': ordem_estrategias}, labels={'horas_mes': 'Horas por mês', 'estrategia': 'Estratégia'}, title='Falhas do KEV corrigidas a tempo por horas da equipe')
    colunas[1].plotly_chart(grafico)

    st.subheader('Tabela das estratégias', divider='gray')
    tabela = pd.DataFrame({
        'risco pendente médio': linhas['risco_pendente_medio'].round(0),
        'risco x EPSS pendente médio': linhas['risco_epss_pendente_medio'].round(1),
        'KEV a tempo': linhas['kev_a_tempo'].astype(int).astype(str) + ' de ' + linhas['kev_possiveis'].astype(int).astype(str),
        'dias de exposição KEV': linhas['dias_exposicao_kev'].astype(int),
        'SLA crít./alta (%)': linhas['sla_cumprido_pct'].round(1),
        'nunca corrigidas (%)': linhas['nunca_corrigidas_pct'].round(1),
        '% do ótimo': linhas['pct_otimo_medio'].round(2),
    }).loc[estrategias]
    st.dataframe(tabela)
    st.caption('Com decisões mensais, ' + formatar(escolhida['sla_possivel_pct'], 1) + '% das pendências críticas e altas poderiam cumprir o SLA. O resto já está fora do prazo na primeira decisão possível.')

    st.subheader('Tempo de decisão com muitas opções', divider='gray')
    st.dataframe(escala, hide_index=True)
    st.write('Com cerca de 24 itens, os dois métodos decidem em milissegundos. O ótimo cresce com o número de opções vezes as horas, e o guloso só ordena a lista, então a diferença aparece em organizações grandes. Os tempos foram medidos no notebook de modelagem e mudam um pouco a cada execução.')

with abas[2]:
    st.subheader('O que a estratégia ' + destaque + ' escolheu em cada mês', divider='gray')
    plano = mensal[(mensal['cenario'] == cenario) & (mensal['horas_mes'] == horas_mes) & (mensal['estrategia'] == destaque)]
    rotulos = []
    for data in plano['data_decisao']:
        rotulos.append(data.strftime('%m/%Y'))
    rotulo = st.select_slider('Mês da decisão', options=rotulos, value=rotulos[-1])
    data = plano['data_decisao'].iloc[rotulos.index(rotulo)]
    linha = plano[plano['data_decisao'] == data].iloc[0]
    colunas = st.columns(4)
    colunas[0].metric('Horas usadas', str(int(linha['horas_usadas'])) + ' de ' + str(horas_mes))
    colunas[1].metric('Risco eliminado', formatar(linha['risco_eliminado']))
    colunas[2].metric('Risco que sobrou', formatar(linha['risco_pendente']))
    colunas[3].metric('Pendências que sobraram', formatar(linha['pendencias']))

    simulada = simular_cenario(cenario, horas_mes, destaque)
    pendentes = simulada[(simulada['primeira_decisao'] <= data) & (simulada['corrigido_em'].isna() | (simulada['corrigido_em'] >= data))].copy()
    pendentes['risco_epss'] = pendentes['risco'] * pendentes['cve'].map(epss_por_data[data])
    opcoes = montar_opcoes(pendentes, coluna_do_valor(destaque))
    opcoes['risco por hora'] = (opcoes['valor'] / opcoes['horas']).round(1)
    escolhidos = []
    if pd.notna(linha['itens_escolhidos']):
        escolhidos = linha['itens_escolhidos'].split(' | ')
    opcoes['atualizado no mês'] = opcoes['item'].isin(escolhidos)
    opcoes['valor'] = opcoes['valor'].round(2)
    opcoes = opcoes.sort_values('risco por hora', ascending=False)
    opcoes = opcoes[['item', 'atualizado no mês', 'pendencias', 'valor', 'horas', 'risco por hora', 'maior_nota']]
    opcoes.columns = ['item', 'atualizado no mês', 'pendências', 'risco (valor)', 'horas', 'risco por hora', 'maior nota CVSS']
    st.dataframe(opcoes, hide_index=True)
    st.write('A tabela mostra as opções do mês, ou seja, os itens com vulnerabilidades pendentes, em ordem de risco por hora. O valor usa o risco da estratégia em destaque: só a gravidade, ou a gravidade vezes o EPSS do dia.')

with abas[3]:
    st.subheader('Inventário do cenário', divider='gray')
    st.caption('Inventário hipotético, montado pelo grupo com softwares comuns no ambiente. Criticidade, exposição e horas são estimativas do grupo.')
    st.dataframe(inventario, hide_index=True)

    st.subheader(item, divider='gray')
    simulada = simular_cenario(cenario, horas_mes, destaque)
    do_item = simulada[simulada['item'] == item].copy()
    do_item = do_item[(do_item['publicado'].dt.year >= anos[0]) & (do_item['publicado'].dt.year <= anos[1]) & do_item['severidade'].isin(gravidades)]
    linha_inventario = inventario[inventario['item'] == item].iloc[0]
    colunas = st.columns(5)
    colunas[0].metric('CVEs no filtro', formatar(len(do_item)))
    colunas[1].metric('No KEV', formatar(do_item['na_kev'].sum()))
    colunas[2].metric('Criticidade', str(linha_inventario['criticidade']))
    colunas[3].metric('Exposição', linha_inventario['exposicao'])
    colunas[4].metric('Horas para atualizar', str(linha_inventario['horas']))

    if len(do_item) > 0:
        do_item['ano'] = do_item['publicado'].dt.year.astype(str)
        por_ano = do_item.groupby(['ano', 'severidade']).size().reset_index()
        por_ano.columns = ['ano', 'severidade', 'cves']
        grafico = px.bar(por_ano, x='ano', y='cves', color='severidade', color_discrete_map=cores_gravidade, category_orders={'severidade': ordem_gravidade}, labels={'ano': 'Ano de publicação', 'cves': 'CVEs', 'severidade': 'Gravidade'}, title='CVEs do item por ano e gravidade')
        st.plotly_chart(grafico)

        do_item['situação'] = 'pendente no fim'
        do_item.loc[do_item['corrigido_em'].notna(), 'situação'] = 'corrigida'
        do_item['dias até corrigir'] = (do_item['corrigido_em'] - do_item['publicado'].dt.normalize()).dt.days
        do_item['link'] = 'https://nvd.nist.gov/vuln/detail/' + do_item['cve']
        mostrar = do_item.sort_values(['na_kev', 'risco'], ascending=False)
        mostrar['publicado'] = mostrar['publicado'].dt.strftime('%d/%m/%Y')
        mostrar['data_kev'] = mostrar['data_kev'].dt.strftime('%d/%m/%Y').fillna('')
        mostrar['corrigido_em'] = mostrar['corrigido_em'].dt.strftime('%d/%m/%Y').fillna('')
        mostrar['epss_inicial'] = mostrar['epss_inicial'].round(4)
        mostrar = mostrar[['cve', 'publicado', 'severidade', 'nota', 'risco', 'epss_inicial', 'na_kev', 'data_kev', 'situação', 'corrigido_em', 'dias até corrigir', 'link']]
        mostrar.columns = ['cve', 'publicada em', 'gravidade', 'nota', 'risco', 'EPSS inicial', 'no KEV', 'entrou no KEV', 'situação', 'corrigida em', 'dias até corrigir', 'NVD']
        st.dataframe(mostrar, hide_index=True, column_config={'NVD': st.column_config.LinkColumn(display_text='abrir')})
        st.caption('A coluna "corrigida em" mostra quando a estratégia em destaque (' + destaque + ') atualizou o item. As falhas do KEV aparecem primeiro.')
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
    recentes = recentes[['dateAdded', 'cveID', 'vendorProject', 'product', 'vulnerabilityName', 'knownRansomwareCampaignUse', 'dueDate', 'fabricante no inventário']]
    recentes.columns = ['entrou em', 'cve', 'fabricante', 'produto', 'falha', 'ransomware', 'prazo da CISA', 'fabricante no inventário']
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
    st.write('Etapas feitas nos notebooks do repositório: coleta (01), limpeza e transformação (02) e modelagem (03). A tabela abaixo é a verificação de antes e depois da limpeza, gerada pelo notebook 02.')
    st.dataframe(limpeza, hide_index=True)
    st.markdown('''
**Risco de cada vulnerabilidade:** pontos da gravidade (crítica 10, alta 5, média 2, baixa 0,5) x criticidade do item (1 a 3) x exposição (2 se o item fica na internet e a falha pode ser explorada pela rede, 1 nos outros casos). Na versão 2, esse valor é multiplicado pelo EPSS do dia da decisão.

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
