#!/usr/bin/env python3
"""PCAP -> SQL Cloudflare D1. Sem correto.csv, sem acesso remoto, sem bibliotecas externas.
Uso: python HIVE_Exportador_D1_v3_5.py HIVESTxASGARD2.pcapng --guild Hivest
v3.5: detecta o modo automaticamente (Vigrid, Vale of Clash e Stellar Clash).
v3.6: partidas da TYR Cup (relatorio embrulhado em um nivel a mais: 2.1 = partida) entram com a marca competition=TYR_CUP.
      Partidas sem a Hivest (Vale/Stellar/TYR) entram como OBSERVACAO de adversarios: lado principal = vencedor (ou --foco).
"""
import argparse, csv, datetime as dt, hashlib, importlib.util, json
from pathlib import Path

HERE=Path(__file__).resolve().parent

def load(path):
    spec=importlib.util.spec_from_file_location('hive_parser_v33',str(path))
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod

def one(fields,num,wire=None):
    return next((v for f,w,v in fields if f==num and (wire is None or w==wire)),None)

def report_metadata(pcap, parser, rows):
    import struct,zlib
    wanted=int(rows[0]['_match_id'])
    for _,stream in parser.tcp_streams(str(pcap)):
        pos=0
        while pos+4<=len(stream):
            size=struct.unpack_from('<I',stream,pos)[0]
            if not 8<=size<=8000000 or pos+4+size>len(stream):pos+=1;continue
            msg=stream[pos+4:pos+4+size];pos+=4+size
            if len(msg)<15 or msg[4]!=5:continue
            for offset in (12,8,16):
                try:
                    root=parser.parse_pb(zlib.decompress(msg[offset:]));match=parser.parse_pb(one(root,2,2))
                    if one(match,1,0)!=wanted:continue
                    data=parser.parse_pb(one(match,10,2))
                    guilds={}
                    for f,w,v in match:
                        if f in (4,5) and w==2:
                            info=parser.parse_pb(v);gid=one(info,5,0);name=one(info,3,2)
                            if gid is not None and name is not None:guilds[str(gid)]={'id':str(gid),'name':name.decode('utf8')}
                    for f,w,v in data:
                        if f!=3 or w!=2:continue
                        team=parser.parse_pb(v);gid=str(one(team,1,0));group=parser.parse_pb(one(team,2,2))
                        scores={}
                        for a,b,raw in group:
                            if a!=3 or b!=2:continue
                            item=parser.parse_pb(raw);scores[one(item,1,0)]=one(item,2,0)
                        if gid in guilds:guilds[gid].update(score=scores.get(8),kills=scores.get(2))
                    tz=dt.timezone(dt.timedelta(hours=-3))
                    start=dt.datetime.fromtimestamp(one(match,9,0),tz)
                    end_ts=one(match,3,0)
                    end=dt.datetime.fromtimestamp(end_ts,tz) if end_ts and end_ts>1000000000 else None
                    winner=str(one(data,2,0)) if one(data,2,0) is not None else None
                    if len(guilds)!=2:raise ValueError('Duas guildas nao encontradas no relatorio')
                    return {'match_id':str(wanted),'started_at':start.isoformat(),'ended_at':end.isoformat() if end else None,'battle_date':start.date().isoformat(),'guilds':guilds,'winner_id':winner}
                except (ValueError,TypeError,UnicodeError,StopIteration,zlib.error):continue
    raise ValueError('Metadados da partida nao localizados no PCAP')

def sql_literal(value):
    if value is None:return 'NULL'
    if isinstance(value,bool):return '1' if value else '0'
    if isinstance(value,(int,float)):return str(value)
    return "'"+str(value).replace("'","''")+"'"

def insert(table,values):
    return f"INSERT INTO {table} ("+','.join(values)+") VALUES ("+','.join(sql_literal(x) for x in values.values())+");"

def make_vigrid(pcap,guild,parser):
    reports=parser.find_reports(str(pcap))
    if len(reports)!=1:raise ValueError(f'Esperado 1 relatorio no PCAP; encontrados {len(reports)}')
    rows=reports[0]
    if not rows or any(r.get('_layout')!='vigrid_salt' for r in rows):raise ValueError('Somente o layout de guerra validado e aceito')
    meta=report_metadata(pcap,parser,rows)
    # Compatibilidade historica: HIVE e HIVEST representam a mesma guilda no dashboard.
    # A identificacao do confronto usa o ID real do PCAP; apenas o nome exibido e normalizado.
    def canonical(name):
        return 'Hivest' if str(name).strip().casefold() in ('hive', 'hivest') else name
    our=next((g for g in meta['guilds'].values() if canonical(g['name']).casefold()==canonical(guild).casefold()),None)
    if not our:raise ValueError('Guilda informada nao encontrada no PCAP: '+guild)
    opp=next(g for g in meta['guilds'].values() if g['id']!=our['id'])
    winner=meta['guilds'].get(meta['winner_id'])
    if not winner:result='INDEFINIDO'
    elif winner['id']==our['id']:result='VITORIA'
    else:result='DERROTA'
    source_hash=hashlib.sha256(pcap.read_bytes()).hexdigest()
    war={
        'match_id':meta['match_id'],'started_at':meta['started_at'],'ended_at':meta['ended_at'],
        'battle_date':meta['battle_date'],'our_guild_id':our['id'],'our_guild_name':canonical(our['name']),
        'opponent_guild_id':opp['id'],'opponent_guild_name':opp['name'],
        'winner_guild_id':winner['id'] if winner else None,'winner_guild_name':canonical(winner['name']) if winner else None,
        'result':result,'our_score':our.get('score'),'opponent_score':opp.get('score'),
        'our_kills':our.get('kills'),'opponent_kills':opp.get('kills'),'game_mode':'VIGRID',
        'raw_match_json':json.dumps(meta,ensure_ascii=False,separators=(',',':'))}
    commands=['-- Gerado exclusivamente do PCAP. Nao utiliza correto.csv.',
              '-- Verifica duplicidade por ID da partida; nao sobrescreve guerra anterior.',
              'BEGIN TRANSACTION;',
              insert('hive_wars',war).replace('INSERT INTO hive_wars','INSERT OR IGNORE INTO hive_wars',1)]
    players=[]
    for r in rows:
        def c(n):return int(r.get('C:'+str(n),0) or 0)
        # C:20+C:23+C:51+C:65+C:66 = monstros; C:62 = ressuscitacoes.
        # Merito: K+C:18+2*C:20+2*C:65+15*C:19+15*C:51.
        merit=c(2)+c(18)+2*c(20)+2*c(65)+15*c(19)+15*c(51)
        raw={k:v for k,v in r.items() if k.startswith('C:')}
        item={'war_id':None,'character_id':str(r['ID_Personagem']),'character_name':r['Personagem'],
              'guild_id':str(r['Guilda_ID']),'guild_name':canonical(r['Guilda']),
              'job_id':int(r.get('2:4') or 0),'job_name':parser.job_from_code(r.get('2:4')),
              'battlefield':{1:'PRINCIPAL',2:'SECUNDARIO'}.get(r['Tipo_Estatisticas']),
              'stats_type':r['Tipo_Estatisticas'],'power':r.get('Power'),
              'kills':c(2),'deaths':c(3),'assists':c(4),
              'damage_dealt':c(64),'damage_received':c(71),'healing':c(48),
              'duration_seconds':r.get('C:63'),'pp_vigrid':c(1),
              'gp':c(8) if 'C:8' in r else None,
              'merit':merit if any('C:'+str(n) in r for n in (18,19,20,51,65)) else None,
              'resurrections':c(62),'monsters':c(20)+c(23)+c(51)+c(65)+c(66),
              'raw_stats_json':json.dumps(raw,ensure_ascii=False,separators=(',',':'))}
        players.append(item)
        vals={k:v for k,v in item.items() if k!='war_id'}
        cols='war_id,'+','.join(vals)
        params='(SELECT id FROM hive_wars WHERE match_id='+sql_literal(meta['match_id'])+'),'+','.join(sql_literal(v) for v in vals.values())
        commands.append('INSERT OR IGNORE INTO hive_war_players ('+cols+') VALUES ('+params+');')
    imp={'war_id':None,'source_filename':pcap.name,'source_sha256':source_hash,'parser_version':'3.5',
         'status':'CONCLUIDO','total_players':len(players),'notes':'Somente PCAP; titulos excluidos'}
    iv={k:v for k,v in imp.items() if k!='war_id'}
    commands.append('INSERT OR IGNORE INTO hive_war_imports (war_id,'+','.join(iv)+') VALUES ((SELECT id FROM hive_wars WHERE match_id='+sql_literal(meta['match_id'])+'),'+','.join(sql_literal(v) for v in iv.values())+');')
    commands+=['COMMIT;','SELECT id,match_id,battle_date,opponent_guild_name,result FROM hive_wars WHERE match_id='+sql_literal(meta['match_id'])+';']
    return '\n'.join(commands)+'\n',war,players

# ---------------------------------------------------------------------------
# v3.5 - Modos TYR: Vale of Clash e Stellar Clash
# Mapeamento conferido com os relatorios do jogo (TYR treino 05/12 e 06/12/2026).
# ---------------------------------------------------------------------------
JOB_EXTRA={3202:'Champion',5102:'Assassin Cross',5202:'Stalker',6102:'Whitesmith'}
MODE_LABEL={'VIGRID':'Vigrid','VALE_OF_CLASH':'Vale of Clash','STELLAR_CLASH':'Stellar Clash'}
CAMPO={0:'PRINCIPAL',1:'SECUNDARIO'}

def _canonical(name):
    return 'Hivest' if str(name).strip().casefold() in ('hive','hivest') else name

def _signed(v):
    return v-(1<<64) if isinstance(v,int) and v>=1<<63 else v

def _kv(parser,raws):
    out={}
    for raw in raws:
        x=parser.parse_pb(raw);k=one(x,1,0) or 0;v=one(x,2,0) or 0
        out[k]=out.get(k,0)+_signed(v)
    return out

def _all(fields,num,wire=None):
    return [v for f,w,v in fields if f==num and (wire is None or w==wire)]

def _payloads(pcap,parser):
    import struct,zlib
    for _,stream in parser.tcp_streams(str(pcap)):
        pos=0
        while pos+4<=len(stream):
            size=struct.unpack_from('<I',stream,pos)[0]
            if not 8<=size<=8000000 or pos+4+size>len(stream):pos+=1;continue
            msg=stream[pos+4:pos+4+size];pos+=4+size
            if len(msg)<15 or msg[4]!=5:continue
            for off in (12,8,16):
                if len(msg)<=off+2 or msg[off]!=0x78:continue
                try:yield zlib.decompress(msg[off:]);break
                except zlib.error:continue

def _tyr_unwrap(parser,match):
    """TYR Cup: o relatorio vem como 2.1 (um nivel a mais). Retorna a partida interna ou None."""
    if one(match,1,0) is not None or one(match,4,2) is not None:return None
    inner=one(match,1,2)
    if inner is None:return None
    m=parser.parse_pb(inner)
    if one(m,1,0) and one(m,4,2) is not None and one(m,5,2) is not None:return m
    return None

def detect_clash(pcap,parser):
    """Retorna (modo, match, competicao) para relatorios Vale/Stellar (e TYR Cup); None para os demais (Vigrid segue o fluxo antigo)."""
    found={}
    for raw in _payloads(pcap,parser):
        try:
            match=parser.parse_pb(one(parser.parse_pb(raw),2,2))
            comp=None
            inner=_tyr_unwrap(parser,match)
            if inner is not None:match=inner;comp='TYR_CUP'
            if any(f==10 and w==2 for f,w,v in match):continue        # Vigrid
            mid=one(match,1,0)
            if not mid:continue
            mode=None
            if one(match,7,2) is not None and one(match,4,2) is not None:
                inner=parser.parse_pb(one(match,7,2))
                if _all(parser.parse_pb(one(inner,2,2)),1,2):mode='VALE_OF_CLASH'
            else:
                g=one(match,4,2)
                if g is not None and one(parser.parse_pb(g),1,2) is not None:mode='STELLAR_CLASH'
            if mode:found[mid]=(mode,match,comp)
        except (ValueError,TypeError,IndexError,StopIteration):continue
    if not found:return None
    if len(found)>1:raise ValueError(f'Esperado 1 relatorio no PCAP; encontrados {len(found)}')
    return next(iter(found.values()))

def _vale(parser,match):
    """Vale of Clash: match.7.2 -> times; cada time -> campos (0 principal, 1 secundario)."""
    guilds={};entries=[]
    for team_raw in _all(parser.parse_pb(one(parser.parse_pb(one(match,7,2)),2,2)),1,2):
        T=parser.parse_pb(team_raw);gid=str(one(T,1,0));body=parser.parse_pb(one(T,2,2))
        name=one(body,4,2).decode('utf8');ts=_kv(parser,_all(body,2,2))
        g={'id':gid,'name':name,'score':ts.get(6),'morale':ts.get(7),'kills':0,'campos':{},'team_raw':ts}
        for bf_raw in _all(body,1,2):
            bf=parser.parse_pb(bf_raw);campo=CAMPO.get(one(bf,1,0) or 0,'PRINCIPAL');b=parser.parse_pb(one(bf,2,2))
            st=_kv(parser,_all(b,2,2));tot=_kv(parser,_all(b,3,2))
            g['campos'][campo]={'kills':tot.get(0,0),'deaths':tot.get(1,0),'assists':tot.get(40,0),
                'seize_s':st.get(27,st.get(12,0)),'seize_a':st.get(26,st.get(11,0)),'seize_b':st.get(25,st.get(10,0)),
                'unseal_s':st.get(24,0),'unseal_a':st.get(23,0),'unseal_b':st.get(22,0)}
            g['kills']+=tot.get(0,0)
            for p_raw in _all(b,1,2):
                p=parser.parse_pb(p_raw);q=parser.parse_pb(one(p,2,2))
                a=_kv(parser,_all(q,1,2));i=_kv(parser,_all(q,2,2))
                raw={**{'1:'+str(k):v for k,v in sorted(a.items())},**{'2:'+str(k):v for k,v in sorted(i.items())}}
                entries.append({'id':str(one(p,1,0)),'name':one(q,3,2).decode('utf8').strip(),'gid':gid,'campo':campo,
                    'job':i.get(4,0),'kills':a.get(0,0),'deaths':a.get(1,0),'assists':a.get(40,0),
                    'damage_dealt':a.get(13,0),'damage_received':a.get(12,0),'healing':a.get(11,0),
                    'duration':i.get(16,0),'score_points':a.get(21,i.get(1,0)),
                    'flags':i.get(12,0)+i.get(11,0)+i.get(10,0),'resurrections':i.get(28,0),
                    'monsters':None,'boss_kills':None,'raw':raw})
        guilds[gid]=g
    return guilds,entries

def _stellar(parser,match):
    """Stellar Clash: match.4 e match.5 = guildas; .1 principal e .2 secundario; .5 = jogadores."""
    guilds={};entries=[]
    for gf in (4,5):
        G=parser.parse_pb(one(match,gf,2));gid=str(one(G,5,0));name=one(G,3,2).decode('utf8')
        g={'id':gid,'name':name,'score':0,'kills':0,'campos':{}}
        for bf_num,campo in ((1,'PRINCIPAL'),(2,'SECUNDARIO')):
            raw_bf=one(G,bf_num,2)
            if raw_bf is None:continue
            B=parser.parse_pb(raw_bf)
            info={'kills':one(B,1,0) or 0,'tablets':one(B,2,0) or 0,'monsters':one(B,3,0) or 0,'boss':one(B,4,0) or 0,'score':one(B,6,0) or 0}
            g['campos'][campo]=info;g['kills']+=info['kills']
            if campo=='PRINCIPAL':g['score']=info['score']
            for p_raw in _all(B,5,2):
                P=parser.parse_pb(p_raw);simple={f:v for f,w,v in P if w==0}
                raw={'P:'+str(k):v for k,v in sorted(simple.items())}
                breakdown={}
                for f in (15,16,17):     # 15 dano causado, 16 dano recebido, 17 cura: lista (categoria, valor)
                    for sub in _all(P,f,2):
                        x=parser.parse_pb(sub);cat=one(x,1,0) or 0;val=one(x,2,0) or 0
                        breakdown[f'{f}:{cat}']=breakdown.get(f'{f}:{cat}',0)+val
                raw.update(sorted(breakdown.items()))
                entries.append({'id':str(simple.get(1)),'name':one(P,2,2).decode('utf8').strip(),'gid':gid,'campo':campo,
                    'job':simple.get(10,0),'kills':simple.get(5,0),'deaths':simple.get(7,0),'assists':simple.get(6,0),
                    'damage_dealt':breakdown.get('15:0',0),
                    # dano recebido = soma de todas as categorias (0 = jogadores, 3/17/23 = monstros e estruturas);
                    # e o mesmo numero do ranking oficial "DMG Taken" da TYR Cup
                    'damage_received':sum(v for k,v in breakdown.items() if k.startswith('16:')),
                    'healing':simple.get(13,breakdown.get('17:0',0)),'duration':simple.get(12,0),
                    'score_points':simple.get(8,0),'flags':simple.get(9,0),'resurrections':simple.get(14,0),
                    'monsters':simple.get(3,0),'boss_kills':simple.get(4,0),'raw':raw})
        guilds[gid]=g
    return guilds,entries

SUM_KEYS=('kills','deaths','assists','damage_dealt','damage_received','healing','duration','score_points','flags','resurrections','monsters','boss_kills')

def _merge(entries):
    """Um registro por personagem (UNIQUE war_id+character_id). Quem jogou nos dois campos tem os numeros somados;
    o campo registrado e aquele em que o jogador ficou mais tempo. O detalhe por campo fica em raw_stats_json."""
    by={}
    for e in entries:
        k=(e['gid'],e['id'])
        if k not in by:by[k]={'base':dict(e),'parts':[e]}
        else:by[k]['parts'].append(e)
    out=[]
    for k,v in by.items():
        parts=v['parts'];m=dict(v['base'])
        for key in SUM_KEYS:
            vals=[p[key] for p in parts if p[key] is not None]
            m[key]=sum(vals) if vals else None
        main=max(parts,key=lambda p:p['duration'] or 0)
        m['campo']=main['campo'];m['job']=next((p['job'] for p in parts if p['job']),0)
        m['raw']={**main['raw'],'campos':{p['campo']:{**p['raw']} for p in parts}} if len(parts)>1 else main['raw']
        out.append(m)
    return out

def make_clash(pcap,guild,parser,mode,match,competition=None,focus=None):
    tz=dt.timezone(dt.timedelta(hours=-3))
    guilds,entries=(_vale if mode=='VALE_OF_CLASH' else _stellar)(parser,match)
    if len(guilds)!=2:raise ValueError('Duas guildas nao encontradas no relatorio')
    our=next((g for g in guilds.values() if _canonical(g['name']).casefold()==_canonical(guild).casefold()),None)
    winner_id=str(one(match,2,0)) if one(match,2,0) is not None else None
    scout=our is None
    if scout:
        # Partida de outras guildas (observacao de adversarios): o lado principal e a guilda em foco,
        # senao a vencedora, senao a de maior placar.
        if focus:our=next((g for g in guilds.values() if _canonical(g['name']).casefold()==_canonical(focus).casefold()),None)
        if not our and winner_id in guilds:our=guilds[winner_id]
        if not our:our=max(guilds.values(),key=lambda g:g.get('score') or 0)
    opp=next(g for g in guilds.values() if g['id']!=our['id'])
    if winner_id not in guilds:   # reserva: maior placar
        a,b=our.get('score') or 0,opp.get('score') or 0
        winner_id=our['id'] if a>b else opp['id'] if b>a else None
    winner=guilds.get(winner_id)
    result='INDEFINIDO' if not winner else 'VITORIA' if winner['id']==our['id'] else 'DERROTA'
    start_ts=one(match,9,0);end_ts=one(match,3,0)
    start=dt.datetime.fromtimestamp(start_ts,tz)
    end=dt.datetime.fromtimestamp(end_ts,tz) if end_ts and end_ts>1000000000 else None
    match_id=str(one(match,1,0))
    label=('Observação · ' if scout else '')+('TYR Cup · ' if competition=='TYR_CUP' else '')+MODE_LABEL[mode]
    meta={'match_id':match_id,'mode':mode,'mode_label':label,'competition':competition,'scout':scout,'started_at':start.isoformat(),
          'ended_at':end.isoformat() if end else None,'battle_date':start.date().isoformat(),
          'guilds':{gid:{k:v for k,v in g.items() if k!='team_raw'} for gid,g in guilds.items()},'winner_id':winner_id}
    war={'match_id':match_id,'started_at':meta['started_at'],'ended_at':meta['ended_at'],'battle_date':meta['battle_date'],
         'our_guild_id':our['id'],'our_guild_name':_canonical(our['name']),'opponent_guild_id':opp['id'],'opponent_guild_name':opp['name'],
         'winner_guild_id':winner['id'] if winner else None,'winner_guild_name':_canonical(winner['name']) if winner else None,
         'result':result,'our_score':our.get('score'),'opponent_score':opp.get('score'),
         'our_kills':our.get('kills'),'opponent_kills':opp.get('kills'),'game_mode':mode,
         'raw_match_json':json.dumps(meta,ensure_ascii=False,separators=(',',':'))}
    players=[]
    for e in _merge(entries):
        if not e['name']:continue
        g=guilds[e['gid']]
        players.append({'war_id':None,'character_id':e['id'],'character_name':e['name'],'guild_id':e['gid'],'guild_name':_canonical(g['name']),
            'job_id':int(e['job'] or 0),'job_name':JOB_EXTRA.get(e['job']) or parser.job_from_code(e['job']),'battlefield':e['campo'],
            'stats_type':1 if e['campo']=='PRINCIPAL' else 2,'power':None,
            'kills':e['kills'],'deaths':e['deaths'],'assists':e['assists'],
            'damage_dealt':e['damage_dealt'],'damage_received':e['damage_received'],'healing':e['healing'],
            'duration_seconds':e['duration'],'pp_vigrid':None,'gp':None,'merit':None,
            'resurrections':e['resurrections'],'monsters':e['monsters'],
            'score_points':e['score_points'],'flags':e['flags'],'boss_kills':e['boss_kills'],
            'raw_stats_json':json.dumps({'modo':mode,**e['raw']},ensure_ascii=False,separators=(',',':'))})
    source_hash=hashlib.sha256(pcap.read_bytes()).hexdigest()
    mid=sql_literal(match_id)
    commands=['-- Gerado exclusivamente do PCAP ('+label+'). Requer a migracao v3.5 (colunas game_mode, score_points, flags, boss_kills).',
              'BEGIN TRANSACTION;',insert('hive_wars',war).replace('INSERT INTO hive_wars','INSERT OR IGNORE INTO hive_wars',1)]
    for p in players:
        vals={k:v for k,v in p.items() if k!='war_id'}
        commands.append('INSERT OR IGNORE INTO hive_war_players (war_id,'+','.join(vals)+') VALUES ((SELECT id FROM hive_wars WHERE match_id='+mid+'),'+','.join(sql_literal(v) for v in vals.values())+');')
    iv={'source_filename':pcap.name,'source_sha256':source_hash,'parser_version':'3.5','status':'CONCLUIDO','total_players':len(players),'notes':'Somente PCAP; modo '+label}
    commands.append('INSERT OR IGNORE INTO hive_war_imports (war_id,'+','.join(iv)+') VALUES ((SELECT id FROM hive_wars WHERE match_id='+mid+'),'+','.join(sql_literal(v) for v in iv.values())+');')
    commands+=['COMMIT;','SELECT id,match_id,battle_date,game_mode,opponent_guild_name,result FROM hive_wars WHERE match_id='+mid+';']
    return '\n'.join(commands)+'\n',war,players

def make(pcap,guild,parser,focus=None):
    """Entrada unica: Vale/Stellar pelo leitor novo; demais relatorios seguem o fluxo Vigrid original."""
    clash=detect_clash(pcap,parser)
    if clash:return make_clash(pcap,guild,parser,*clash,focus=focus)
    return make_vigrid(pcap,guild,parser)

def main():
    a=argparse.ArgumentParser();a.add_argument('pcap',type=Path);a.add_argument('--guild',default='Hivest');a.add_argument('--parser',type=Path,default=HERE/'extrator_hive_d1_v3_3_minutos.py');a.add_argument('--output',type=Path);a.add_argument('--foco',help='Observacao: guilda principal quando a Hivest nao esta na partida (padrao: vencedora)');args=a.parse_args()
    parser=load(args.parser);sql,war,players=make(args.pcap,args.guild,parser,args.foco)
    out=args.output or args.pcap.with_name('HIVE_Importar_'+war['battle_date']+'.sql');out.write_text(sql,encoding='utf8')
    meta=(json.loads(war.get('raw_match_json') or '{}') or {}) if war.get('game_mode')!='VIGRID' else {}
    print('SQL:',out,'\nModo:',meta.get('mode_label') or MODE_LABEL.get(war.get('game_mode'),war.get('game_mode')),'\nPartida:',war['match_id'],'\nResultado:',war['result'],war['our_score'],'x',war['opponent_score'],'\nAdversario:',war['opponent_guild_name'],'\nJogadores:',len(players))
if __name__=='__main__':main()
