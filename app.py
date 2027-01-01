import streamlit as st
import streamlit.components.v1 as components
import psycopg, pyotp, qrcode, secrets, hashlib, io, json, calendar, re, html, time, operator, ast
from psycopg.types.json import Jsonb
from argon2 import PasswordHasher
from datetime import datetime, date, timedelta, timezone
from zoneinfo import ZoneInfo
from docx import Document
from bs4 import BeautifulSoup
import bleach
import extra_streamlit_components as esc
from streamlit_quill import st_quill
st.set_page_config(page_title='OK-AGO',page_icon='▦',layout='wide')
TZ=ZoneInfo('Asia/Tokyo'); ADMIN='kosuke.oku'; ph=PasswordHasher()
def now(): return datetime.now(TZ)
def db(sql,args=(),fetch=False):
    with psycopg.connect(st.secrets['DATABASE_URL']) as c:
        with c.cursor() as cur:
            cur.execute(sql,args)
            return cur.fetchall() if fetch else None
@st.cache_resource
def init():
    db('''CREATE TABLE IF NOT EXISTS ago_users (name text PRIMARY KEY,pw text NOT NULL, otp text, pending text, fresh boolean DEFAULT true, last_otp bigint DEFAULT -1, failures int DEFAULT 0, blocked timestamptz);
    CREATE TABLE IF NOT EXISTS ago_sessions (token text PRIMARY KEY, name text REFERENCES ago_users ON DELETE CASCADE, expires timestamptz);
    CREATE TABLE IF NOT EXISTS ago_items (id text PRIMARY KEY, owner text REFERENCES ago_users ON DELETE CASCADE, kind text, data jsonb);
    CREATE TABLE IF NOT EXISTS ago_links (sender text REFERENCES ago_users ON DELETE CASCADE, receiver text REFERENCES ago_users ON DELETE CASCADE, accepted boolean DEFAULT false, PRIMARY KEY(sender,receiver));
    CREATE TABLE IF NOT EXISTS ago_logs (at timestamptz DEFAULT now(), actor text, action text);''')
    db('INSERT INTO ago_users(name,pw) VALUES(%s,%s) ON CONFLICT DO NOTHING',(ADMIN,ph.hash(st.secrets['ADMIN_BOOTSTRAP_PASSWORD'])))
init()
def log(u,a): db('INSERT INTO ago_logs(actor,action) VALUES(%s,%s)',(u,a))
def digest(t): return hashlib.sha256(t.encode()).hexdigest()
cm=esc.CookieManager(key='ago_cookie')
def session(t):
    if not t:return None
    r=db('SELECT name FROM ago_sessions WHERE token=%s AND expires>now()',(digest(t),),True)
    return r[0][0] if r else None
st.markdown('''<style>.block-container{max-width:1050px;padding-top:2rem} div.stButton>button{min-height:3rem;border-radius:12px} </style>''',unsafe_allow_html=True)
if not st.session_state.get('started'):
    st.markdown('<div style="text-align:center;padding:12vh 0 4vh"><div style="font-size:72px;color:#b58b52">▦</div><h1>OK-AGO</h1><p>Small Tools, Better Days.</p></div>',unsafe_allow_html=True)
    if st.button('TAP TO START',use_container_width=True): st.session_state.started=True;st.rerun()
    st.stop()
token=st.session_state.get('token') or cm.get('ago_session'); u=session(token)
def verify(p,h):
    try:return ph.verify(h,p)
    except Exception:return False
def fail(name):
    db("UPDATE ago_users SET failures=failures+1, blocked=CASE WHEN failures>=4 THEN now()+interval '15 minutes' ELSE blocked END WHERE name=%s",(name,));log(name,'認証失敗')
if not u:
    st.title('OK-AGO / ログイン')
    with st.form('login'):
        name=st.text_input('ユーザ名'); pw=st.text_input('パスワード',type='password'); go=st.form_submit_button('次へ')
    if go:
        r=db('SELECT pw,blocked FROM ago_users WHERE name=%s',(name,),True)
        if r and (not r[0][1] or r[0][1]<now()) and verify(pw,r[0][0]):st.session_state.pre=(name,time.time(),r[0][0]);st.rerun()
        else:fail(name);st.error('認証できません')
    pre=st.session_state.get('pre')
    if pre and time.time()-pre[1]<300:
        name=pre[0]; r=db('SELECT otp,pending,fresh,last_otp,blocked,pw FROM ago_users WHERE name=%s',(name,),True)
        if not r or r[0][5]!=pre[2] or (r[0][4] and r[0][4]>now()):st.session_state.pop('pre',None);st.stop()
        otp,pending,fresh,last,_,_=r[0]
        if not otp:
            if not pending:
                pending=pyotp.random_base32();db('UPDATE ago_users SET pending=%s WHERE name=%s',(pending,name))
            qr=qrcode.make(pyotp.TOTP(pending).provisioning_uri(name,issuer_name='OK-AGO')); b=io.BytesIO();qr.save(b,format='PNG');st.image(b.getvalue(),width=200);st.code(pending);st.warning('認証アプリに登録してください。初回登録は管理者から別途受け取る登録コードが必要です。')
        with st.form('otp'):
            code=st.text_input('認証アプリの6桁コード'); enroll=st.text_input('初回登録コード',type='password') if not otp else ''
            new=st.text_input('新しいパスワード（12文字以上）',type='password') if fresh else ''
            submit=st.form_submit_button('ログイン')
        if submit:
            step=int(time.time())//30
            expected=st.secrets['ADMIN_ENROLL_CODE'] if name==ADMIN else next((x[0]['code'] for x in db("SELECT data FROM ago_items WHERE owner=%s AND kind='enroll'",(name,),True)), '')
            valid=(otp or (expected and secrets.compare_digest(enroll,expected))) and pyotp.TOTP(otp or pending).verify(code) and step>last and (not fresh or len(new)>=12 and new!=name)
            if valid:
                with psycopg.connect(st.secrets['DATABASE_URL']) as c:
                    result=c.execute('UPDATE ago_users SET otp=%s,pending=NULL,fresh=false,pw=%s,last_otp=%s,failures=0,blocked=NULL WHERE name=%s AND last_otp<%s AND pw=%s RETURNING name',(otp or pending,ph.hash(new) if fresh else pre[2],step,name,step,pre[2])).fetchone()
                    if result:
                        t=secrets.token_urlsafe(32);c.execute("INSERT INTO ago_sessions VALUES(%s,%s,now()+interval '12 hours')",(digest(t),name));c.execute("DELETE FROM ago_items WHERE owner=%s AND kind='enroll'",(name,))
                if result:
                    st.session_state.token=t;st.session_state.pop('pre',None);cm.set('ago_session',t,expires_at=datetime.now(timezone.utc)+timedelta(hours=12),key='set_session');log(name,'ログイン');st.success('認証完了。ホームを開いてください。');st.button('ホームへ');st.stop()
            fail(name);st.error('認証コードまたは新パスワードを確認してください')
    st.stop()
def peers():return [r[0] for r in db('SELECT CASE WHEN sender=%s THEN receiver ELSE sender END FROM ago_links WHERE accepted AND (sender=%s OR receiver=%s)',(u,u,u),True)]
def put(kind,data,id=None,owner=None):
    id=id or secrets.token_hex(16);db('INSERT INTO ago_items VALUES(%s,%s,%s,%s) ON CONFLICT(id) DO UPDATE SET data=EXCLUDED.data WHERE ago_items.owner=EXCLUDED.owner AND ago_items.kind=EXCLUDED.kind',(id,owner or u,kind,Jsonb(data)));return id
def items(kind):return db('SELECT id,owner,data FROM ago_items WHERE kind=%s AND (owner=%s OR owner=ANY(%s))',(kind,u,peers()),True)
def visible(row):
    _,o,d=row;return o==u or (not d.get('private',True) and (not d.get('shared') or u in d['shared']))
def delete(id):db('DELETE FROM ago_items WHERE id=%s AND owner=%s',(id,u));st.rerun()
def chat(target, event=None):
    if target not in peers():return
    for _,o,d in items('chat'):
        if d.get('event')==event and ((o==u and d['to']==target) or (o==target and d['to']==u)):st.write(f"{o} · {d['at']}");st.write(d['text'])
    with st.form('chat'+str(event)+target,clear_on_submit=True):
        msg=st.text_area('メッセージ');send=st.form_submit_button('送信')
    if send and msg.strip() and target in peers():put('chat',dict(to=target,event=event,text=msg,at=now().isoformat(timespec='minutes')));st.rerun()
with st.sidebar:
    st.title('OK-AGO');st.caption('Small Tools, Better Days.');st.write(u)
    if st.button('ログアウト'):
        db('DELETE FROM ago_sessions WHERE token=%s',(digest(token),));st.session_state.pop('token',None);cm.delete('ago_session');st.rerun()
    with st.expander('パスワード変更'):
        old=st.text_input('現在のPW',type='password');new=st.text_input('新PW',type='password')
        if st.button('変更'):
            h=db('SELECT pw FROM ago_users WHERE name=%s',(u,),True)[0][0]
            if verify(old,h) and len(new)>=12:db('UPDATE ago_users SET pw=%s WHERE name=%s',(ph.hash(new),u));db('DELETE FROM ago_sessions WHERE name=%s',(u,));st.rerun()
            else:st.error('入力を確認してください')
    if st.button('ホーム'):st.session_state.page='ホーム';st.rerun()
menus=['カレンダー','アラーム','ストップウォッチ','タイマー','電卓','チャット','メモ帳','共有']+(['管理者'] if u==ADMIN else [])
page=st.session_state.get('page','ホーム')
if page=='ホーム':
    st.title('OK-AGO');st.caption('Small Tools, Better Days.')
    for i in range(0,len(menus),2):
        for col,m in zip(st.columns(2),menus[i:i+2]):
            if col.button(m,use_container_width=True):st.session_state.page=m;st.rerun()
    st.stop()
st.title(page)
if page=='共有':
    target=st.text_input('共有したいユーザ名')
    if st.button('申請') and target!=u:
        if db('SELECT 1 FROM ago_users WHERE name=%s',(target,),True):db('INSERT INTO ago_links VALUES(%s,%s,false) ON CONFLICT DO NOTHING',(u,target));st.success('申請しました')
        else:st.error('ユーザが見つかりません')
    for a,b,ok in db('SELECT * FROM ago_links WHERE sender=%s OR receiver=%s',(u,u),True):
        c,d,e=st.columns(3);c.write(f'{a} → {b} '+('承認済' if ok else '申請中'))
        if b==u and not ok and d.button('承認',key=a+b):db('UPDATE ago_links SET accepted=true WHERE sender=%s AND receiver=%s',(a,b));st.rerun()
        if e.button('解除 / 拒否',key='del'+a+b):db('DELETE FROM ago_links WHERE (sender=%s AND receiver=%s) OR (sender=%s AND receiver=%s)',(a,b,b,a));st.rerun()
elif page=='チャット':
    p=st.selectbox('相手',peers(),index=None)
    if p:chat(p)
elif page=='管理者' and u==ADMIN:
    n=st.text_input('新規ユーザ名')
    def enroll_user(n):
        code=secrets.token_urlsafe(18);put('enroll',{'code':code},owner=n);st.code(code);st.caption('本人に安全な経路で渡してください')
    if st.button('登録') and re.fullmatch(r'[A-Za-z0-9_.-]{1,64}',n or ''):
        if db('SELECT 1 FROM ago_users WHERE name=%s',(n,),True):st.error('登録済み')
        else:db('INSERT INTO ago_users(name,pw) VALUES(%s,%s)',(n,ph.hash(n)));enroll_user(n);log(u,'登録 '+n)
    names=[r[0] for r in db('SELECT name FROM ago_users ORDER BY name',fetch=True) if r[0]!=ADMIN];n=st.selectbox('管理対象',names,index=None);confirm=st.checkbox('操作を確認しました')
    if n and confirm:
        if st.button('PW・二要素認証リセット'):
            db('UPDATE ago_users SET pw=%s,otp=NULL,pending=NULL,fresh=true,last_otp=-1,failures=0,blocked=NULL WHERE name=%s',(ph.hash(n),n));db('DELETE FROM ago_sessions WHERE name=%s',(n,));db("DELETE FROM ago_items WHERE owner=%s AND kind='enroll'",(n,));enroll_user(n);log(u,'リセット '+n)
        if st.button('ユーザ削除'):db('DELETE FROM ago_users WHERE name=%s',(n,));log(u,'削除 '+n);st.rerun()
    st.dataframe(db('SELECT at,actor,action FROM ago_logs ORDER BY at DESC LIMIT 500',fetch=True))
elif page=='カレンダー':
    today=now().date(); month=st.date_input('表示月',today); selected=st.session_state.get('day',today)
    rows=[r for r in items('event') if visible(r)]
    def occurs(d,day):
        a=date.fromisoformat(d['start']);b=date.fromisoformat(d['end']);delta=(day-a).days;span=(b-a).days
        if delta<0:return False
        repeat=d.get('repeat','なし')
        if repeat=='毎日':return True
        if repeat=='毎週':return delta%7<=span
        if repeat=='毎月':
            for offset in range(span+1):
                x=day-timedelta(days=offset)
                if x>=a and x.day==a.day:return True
            return False
        return delta<=span
    if st.button('＋ 予定登録'):st.session_state.edit_event='new'
    for c,w in zip(st.columns(7),['月','火','水','木','金','土','日']):c.caption(w)
    for week in calendar.Calendar().monthdatescalendar(month.year,month.month):
        for c,day in zip(st.columns(7),week):
            count=sum(occurs(d,day) for _,_,d in rows)
            if c.button(f'{day.day}'+(f' · {count}' if count else ''),key=str(day),disabled=day.month!=month.month,use_container_width=True):st.session_state.day=day;st.rerun()
    st.subheader(str(selected)+' の予定')
    for id,o,d in rows:
        if occurs(d,selected):
            with st.expander(('終日' if d['all'] else d['time'])+' '+d['title']+' / '+o):
                st.write(d['start'],d['end'],d['finish']);st.caption('共有者: '+', '.join(d['shared']))
                if o==u:
                    if st.button('編集',key='e'+id):st.session_state.edit_event=id;st.rerun()
                    if st.button('削除',key='d'+id):delete(id)
                targets=[p for p in peers() if p==o or p in d['shared']]
                p=st.selectbox('予定チャット',targets,index=None,key='p'+id)
                if p:chat(p,id)
    edit=st.session_state.get('edit_event')
    if edit:
        d=next((d for i,o,d in rows if i==edit and o==u),{})
        with st.form('event'):
            title=st.text_input('タイトル',d.get('title',''));private=st.checkbox('非公開',d.get('private',True));shared=st.multiselect('共有者',peers(),default=[p for p in d.get('shared',[]) if p in peers()]);all_day=st.checkbox('終日',d.get('all',False));a=st.date_input('開始日',date.fromisoformat(d.get('start',str(selected))));at=st.time_input('開始時間',datetime.strptime(d.get('time','09:00'),'%H:%M').time());b=st.date_input('終了日',date.fromisoformat(d.get('end',str(selected))));bt=st.time_input('終了時間',datetime.strptime(d.get('finish','10:00'),'%H:%M').time());rem=st.number_input('リマインダー（分前、-1はなし）',-1,10080,d.get('rem',-1));opts=['なし','毎日','毎週','毎月'];rep=st.selectbox('繰り返し',opts,index=opts.index(d.get('repeat','なし')));save=st.form_submit_button('保存')
        if save:
            if title and (b>a or (b==a and (all_day or bt>=at))):put('event',dict(title=title,private=private,shared=shared,all=all_day,start=str(a),end=str(b),time=at.strftime('%H:%M'),finish=bt.strftime('%H:%M'),rem=rem,repeat=rep),None if edit=='new' else edit);st.session_state.pop('edit_event');st.rerun()
            else:st.error('タイトルと日時を確認してください')
        if st.button('キャンセル'):st.session_state.pop('edit_event');st.rerun()
    reminders=[]
    for _,_,d in rows:
        if d['rem']>=0:
            for day in [today,today+timedelta(days=1)]:
                if occurs(d,day):
                    t=datetime.combine(day,datetime.strptime(d['time'],'%H:%M').time(),TZ)-timedelta(minutes=d['rem']);reminders.append([t.timestamp()*1000,d['title']])
    payload=json.dumps(reminders,ensure_ascii=True).replace('<','\\u003c')
    components.html('''<button onclick="enabled=true; if(window.Notification) Notification.requestPermission()">リマインダーを有効化</button><div id="msg"></div><script>let enabled=false,seen=new Set(),rows='''+payload+''';setInterval(()=>{if(!enabled)return;for(let [t,s] of rows){if(Date.now()>=t&&Date.now()-t<60000&&!seen.has(t+s)){seen.add(t+s);document.getElementById('msg').textContent=s;if(window.Notification&&Notification.permission==='granted')try{new Notification(s)}catch(e){}}}},1000)</script>''',height=70)
elif page=='メモ帳':
    rows=[r for r in items('note') if visible(r)];options={'new':'＋ 新規メモ',**{i:d['title']+' / '+o for i,o,d in rows}};i=st.selectbox('メモ',list(options),format_func=options.get);o,d=next(((o,d) for j,o,d in rows if j==i),(u,{}))
    def clean(s):return bleach.clean(s,tags=['p','br','strong','b','u','s','em','i','ul','ol','li','span','img','h1','h2','h3','pre','code','blockquote'],attributes={'span':['class'],'p':['class'],'img':['src','alt'],'li':['data-list'],'ul':['data-checked']},protocols=['data'],strip=True)
    if o==u:
        title=st.text_input('タイトル',d.get('title',''));private=st.checkbox('非公開',d.get('private',True));shared=st.multiselect('共有者',peers(),default=[p for p in d.get('shared',[]) if p in peers()]);body=st_quill(value=d.get('body',''),html=True,key='note'+i,toolbar=[['bold','italic','underline','strike'],[{'size':['small',False,'large','huge']}],[{'list':'ordered'},{'list':'bullet'},{'list':'check'}],['image','code-block','clean']]);checks=st.text_area('チェック項目（1行1件）','\n'.join(d.get('checks',[])));done=[x for j,x in enumerate(checks.splitlines()) if st.checkbox(x,value=x in d.get('done',[]),key=i+str(j))];
        if st.button('保存') and title:put('note',dict(title=title,private=private,shared=shared,body=clean(body or ''),checks=checks.splitlines(),done=done),None if i=='new' else i);st.rerun()
        if i!='new' and st.button('削除'):delete(i)
    else:st.markdown(clean(d['body']),unsafe_allow_html=False);st.write(d.get('checks',[]));body=d['body'];title=d['title'];done=d.get('done',[]);checks='\n'.join(d.get('checks',[]))
    soup=BeautifulSoup(clean(body or ''),'html.parser');doc=Document();doc.add_heading(title or 'メモ',0)
    import base64
    for p in soup.find_all(['p','li','h1','h2','h3','pre']):
        para=doc.add_paragraph()
        for node in p.descendants:
            if isinstance(node,str):
                r=para.add_run(str(node));parents=[x.name for x in node.parents];r.bold=bool({'strong','b'}&set(parents));r.underline='u' in parents;r.font.strike='s' in parents
            elif node.name=='img':
                try:
                    from docx.shared import Inches
                    para.add_run().add_picture(io.BytesIO(base64.b64decode(node['src'].split(',',1)[1])),width=Inches(4))
                except Exception:pass
    for x in checks.splitlines():doc.add_paragraph(('☑ ' if x in done else '☐ ')+x)
    buf=io.BytesIO();doc.save(buf);st.download_button('Word出力',buf.getvalue(),'note.docx')
    if '>python' in soup.get_text():
        st.caption('Pythonはブラウザ内で実行します。サーバーのデータにはアクセスできません。')
        components.html('''<textarea id="code" style="width:95%;height:120px">print("Hello, OK-AGO!")</textarea><button id="run">実行</button><pre id="out"></pre><script>let w;document.getElementById('run').onclick=()=>{if(w)w.terminate();let src=`onmessage=async e=>{try{importScripts('https://cdn.jsdelivr.net/pyodide/v0.27.7/full/pyodide.js');let p=await loadPyodide();p.setStdout({batched:s=>postMessage(s)});p.setStderr({batched:s=>postMessage(s)});let r=await p.runPythonAsync(e.data);if(r!==undefined)postMessage(String(r));}catch(e){postMessage(String(e))}}`;w=new Worker(URL.createObjectURL(new Blob([src],{type:'text/javascript'})));out.textContent='';w.onmessage=e=>out.textContent+=e.data+'\\n';w.postMessage(code.value);setTimeout(()=>w.terminate(),30000)}</script>''',height=300)
elif page=='電卓':
    expr=st.text_input('計算式',placeholder='(12+3)*4')
    def calc(n):
        if isinstance(n,ast.Constant) and type(n.value) in (int,float):return n.value
        if isinstance(n,ast.UnaryOp) and type(n.op) in (ast.UAdd,ast.USub):return calc(n.operand)*(1 if isinstance(n.op,ast.UAdd) else -1)
        if isinstance(n,ast.BinOp) and type(n.op) in (ast.Add,ast.Sub,ast.Mult,ast.Div,ast.Mod):return {ast.Add:operator.add,ast.Sub:operator.sub,ast.Mult:operator.mul,ast.Div:operator.truediv,ast.Mod:operator.mod}[type(n.op)](calc(n.left),calc(n.right))
        raise ValueError()
    if st.button('＝'):
        try:st.metric('結果',str(calc(ast.parse(expr[:200],mode='eval').body)))
        except Exception:st.error('計算式を確認してください')
elif page in ['アラーム','タイマー','ストップウォッチ']:
    if page=='アラーム':
        t=st.time_input('時刻');days=st.multiselect('曜日（空欄は毎日）',list(range(7)),format_func=lambda x:'月火水木金土日'[x]);
        if st.button('追加'):put('alarm',dict(time=t.strftime('%H:%M'),days=days));st.rerun()
        alarms=[]
        for i,o,d in items('alarm'):
            if o==u:
                alarms.append(d);st.write(d['time'],''.join('月火水木金土日'[x] for x in d['days']))
                if st.button('削除',key=i):delete(i)
    else:alarms=[]
    components.html('''<style>button,input{padding:10px;margin:4px;font-size:16px}#display{font: bold 40px monospace}</style><div id="display">00:00:00</div><div id="inputs"><input id="mins" type="number" min="0" value="5">分 <input id="secs" type="number" min="0" max="59" value="0">秒</div><button id="start">開始 / 音を有効化</button><button id="pause">停止</button><button id="reset">リセット</button><button id="lap">ラップ</button><div id="laps"></div><script>const mode='''+json.dumps(page)+''',alarms='''+json.dumps(alarms)+''';let running=false,base=0,elapsed=0,duration=0,ctx,seen=new Set();function beep(){if(!ctx)return;let o=ctx.createOscillator(),g=ctx.createGain();o.connect(g);g.connect(ctx.destination);o.frequency.value=880;g.gain.value=.15;o.start();o.stop(ctx.currentTime+1.5)}function fmt(ms){let s=Math.max(0,Math.floor(ms/1000));return [Math.floor(s/3600),Math.floor(s/60)%60,s%60].map(x=>String(x).padStart(2,'0')).join(':')}inputs.hidden=mode!=='タイマー';lap.hidden=mode!=='ストップウォッチ';start.onclick=()=>{ctx=ctx||new AudioContext();ctx.resume();if(running)return;if(mode==='タイマー'&&!elapsed)duration=(+mins.value*60+ +secs.value)*1000;base=Date.now();running=true};pause.onclick=()=>{if(running)elapsed+=Date.now()-base;running=false};reset.onclick=()=>{running=false;elapsed=0;duration=0;laps.textContent=''};lap.onclick=()=>{let p=document.createElement('p');p.textContent=display.textContent;laps.appendChild(p)};setInterval(()=>{let e=elapsed+(running?Date.now()-base:0);if(mode==='アラーム'){let d=new Date(),t=new Intl.DateTimeFormat('en-GB',{timeZone:'Asia/Tokyo',hour:'2-digit',minute:'2-digit',hourCycle:'h23'}).format(d),day=['Mon','Tue','Wed','Thu','Fri','Sat','Sun'].indexOf(new Intl.DateTimeFormat('en-US',{timeZone:'Asia/Tokyo',weekday:'short'}).format(d));display.textContent=t;if(running)for(let a of alarms){let k=d.toDateString()+a.time;if(t===a.time&&(!a.days.length||a.days.includes(day))&&!seen.has(k)){seen.add(k);beep()}}}else if(mode==='タイマー'){display.textContent=fmt(duration-e);if(running&&e>=duration){running=false;elapsed=0;duration=0;beep()}}else display.textContent=fmt(e)},100)</script>''',height=350)
