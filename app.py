import streamlit as st
import streamlit.components.v1 as components
import psycopg, pyotp, qrcode, secrets, hashlib, io, json, calendar, re, html, time, operator, ast
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool
from functools import lru_cache
from argon2 import PasswordHasher
from datetime import datetime, date, timedelta, timezone
from zoneinfo import ZoneInfo
from docx import Document
from bs4 import BeautifulSoup
import bleach
import base64
import pandas as pd
from PIL import Image, ImageOps
import extra_streamlit_components as esc
from streamlit_quill import st_quill
st.set_page_config(page_title='OK-AGO',page_icon='▦',layout='wide')
TZ=ZoneInfo('Asia/Tokyo'); ADMIN='kosuke.oku'; ph=PasswordHasher()
def now(): return datetime.now(TZ)
@st.cache_resource
def pool():
    return ConnectionPool(st.secrets['DATABASE_URL'], min_size=0, max_size=5, kwargs={'prepare_threshold':None}, open=True)
def db(sql,args=(),fetch=False):
    with pool().connection() as c:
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
    db('CREATE INDEX IF NOT EXISTS ago_items_kind_owner ON ago_items(kind,owner); CREATE INDEX IF NOT EXISTS ago_links_receiver ON ago_links(receiver,accepted);')
    db('INSERT INTO ago_users(name,pw) VALUES(%s,%s) ON CONFLICT DO NOTHING',(ADMIN,ph.hash(st.secrets['ADMIN_BOOTSTRAP_PASSWORD'])))
init()
def log(u,a): db('INSERT INTO ago_logs(actor,action) VALUES(%s,%s)',(u,a))
def digest(t): return hashlib.sha256(t.encode()).hexdigest()
cm=esc.CookieManager(key='ago_cookie')
def session(t):
    if not t:return None
    r=db('SELECT name FROM ago_sessions WHERE token=%s AND expires>now()',(digest(t),),True)
    return r[0][0] if r else None
st.markdown('''<style>.block-container{max-width:1050px;padding-top:2rem;padding-left:1rem;padding-right:1rem} @media(max-width:640px){.block-container{padding-top:3rem} div[data-testid="stHorizontalBlock"]{flex-wrap:nowrap!important;gap:4px} div[data-testid="stColumn"]{min-width:0!important;flex:1 1 0!important} div.stButton>button{padding:4px;font-size:13px;overflow-wrap:anywhere}} div.stButton>button{min-height:3rem;border-radius:12px} </style>''',unsafe_allow_html=True)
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
@lru_cache(maxsize=None)
def peers():return sorted(set(r[0] for r in db('SELECT CASE WHEN sender=%s THEN receiver ELSE sender END FROM ago_links WHERE accepted AND (sender=%s OR receiver=%s)',(u,u,u),True)))
def put(kind,data,id=None,owner=None):
    id=id or secrets.token_hex(16);db('INSERT INTO ago_items VALUES(%s,%s,%s,%s) ON CONFLICT(id) DO UPDATE SET data=EXCLUDED.data WHERE ago_items.owner=EXCLUDED.owner AND ago_items.kind=EXCLUDED.kind',(id,owner or u,kind,Jsonb(data)));return id
def items(kind):return db('SELECT id,owner,data FROM ago_items WHERE kind=%s AND (owner=%s OR owner=ANY(%s))',(kind,u,peers()),True)
def visible(row):
    _,o,d=row;return o==u or (not d.get('private',True) and (not d.get('shared') or u in d['shared']))
def delete(id):db('DELETE FROM ago_items WHERE id=%s AND owner=%s',(id,u));st.rerun()
@lru_cache(maxsize=None)
def profiles():
    return dict(db("SELECT owner,data FROM ago_items WHERE kind='profile' AND owner=ANY(%s)",(peers()+[u],),True))
@lru_cache(maxsize=None)
def profile(name):
    return profiles().get(name,{})
def avatar(name):
    pic=profile(name).get('photo','')
    return '<img class="avatar" src="data:image/jpeg;base64,'+pic+'">' if re.fullmatch(r'[A-Za-z0-9+/=]+',pic) else '<span class="avatar silhouette">👤</span>'
def room_id(members,event=None):return hashlib.sha256(json.dumps([sorted(members),event]).encode()).hexdigest()
@lru_cache(maxsize=None)
def messages():
    out=[]; allowed=set(peers())|{u}
    all_links=db('SELECT sender,receiver FROM ago_links WHERE accepted AND sender=ANY(%s) AND receiver=ANY(%s)',(list(allowed),list(allowed)),True)
    pairs={frozenset(x) for x in all_links}
    events={r[0] for r in items('event') if visible(r)}
    for i,o,d in items('chat'):
        members=sorted(set(d.get('members',[o,d.get('to')]))-{None})
        if u not in members or o not in members or not set(members)<=allowed:continue
        # All participants must remain mutually approved.
        if any(frozenset((a,b)) not in pairs for j,a in enumerate(members) for b in members[j+1:]):continue
        event=d.get('event')
        if event and event not in events:continue
        out.append((i,o,d,members,room_id(members,event)))
    return sorted(out,key=lambda r:(r[2].get('at',''),r[0]))
@lru_cache(maxsize=None)
def read_ids():
    return {r[0] for r in db("SELECT data->>'message' FROM ago_items WHERE owner=%s AND kind='read'",(u,),True)}
def chat(target,event=None):
    members=sorted(set([u]+([target] if isinstance(target,str) else target)))
    if len(members)<2 or not set(members)<=(set(peers())|{u}):return
    links=db('SELECT sender,receiver FROM ago_links WHERE accepted AND sender=ANY(%s) AND receiver=ANY(%s)',(members,members),True)
    if any(frozenset((a,b)) not in {frozenset(x) for x in links} for j,a in enumerate(members) for b in members[j+1:]):st.error('全員が互いに共有承認済みである必要があります');return
    rid=room_id(members,event);seen=read_ids()
    st.markdown('<style>.avatar{width:36px;height:36px;border-radius:50%;object-fit:cover;flex:none}.silhouette{display:inline-flex;align-items:center;justify-content:center;background:#64748b}.msg{display:flex;gap:8px;align-items:flex-start;margin:12px 0}.msg.mine{flex-direction:row-reverse}.bubble{max-width:78%;padding:10px 14px;border-radius:16px;background:#343746;color:white;overflow-wrap:anywhere;white-space:pre-wrap}.mine .bubble{background:#454b91}.meta{font-size:11px;opacity:.8}</style>',unsafe_allow_html=True)
    history=[r for r in messages() if r[4]==rid]
    limit=st.session_state.get('limit'+rid,40)
    if len(history)>limit and st.button('以前のメッセージを表示',key='more'+rid):
        st.session_state['limit'+rid]=limit+40;st.rerun()
    for i,o,d,_,r in history[-limit:]:
        st.markdown(f'<div class="msg {"mine" if o==u else ""}">{avatar(o)}<div class="bubble"><div class="meta">{html.escape(o)} {html.escape(profile(o).get("status",""))} · {html.escape(d["at"][:16].replace("T"," "))}</div>{html.escape(d["text"])}{" <small>（編集済み）</small>" if d.get("edited") else ""}</div></div>',unsafe_allow_html=True)
        if o==u:
            with st.popover('⋯',use_container_width=False):
                with st.form('editmsg'+i):
                    edited=st.text_area('メッセージを編集',d['text'],max_chars=4000)
                    if st.form_submit_button('変更を保存') and edited.strip():
                        db("UPDATE ago_items SET data=data || %s WHERE id=%s AND owner=%s AND kind='chat'",(Jsonb({'text':edited,'edited':now().isoformat()}),i,u));st.rerun()
                confirm=st.checkbox('削除を確認',key='confirm'+i)
                if st.button('削除',key='deletechat'+i,disabled=not confirm):
                    db("DELETE FROM ago_items WHERE id=%s AND owner=%s AND kind='chat'",(i,u));st.rerun()
    unread=[(hashlib.sha256((u+i).encode()).hexdigest(),u,'read',Jsonb({'message':i})) for i,o,d,_,r in history if o!=u and i not in seen]
    if unread:
        with pool().connection() as c:
            with c.cursor() as cur:cur.executemany('INSERT INTO ago_items VALUES(%s,%s,%s,%s) ON CONFLICT DO NOTHING',unread)
    with st.form('chat'+rid,clear_on_submit=True):
        msg=st.text_area('メッセージ',max_chars=4000);send=st.form_submit_button('送信',use_container_width=True)
    if send and msg.strip():put('chat',dict(members=members,event=event,text=msg,at=now().isoformat(),to=next(x for x in members if x!=u)));st.rerun()
with st.sidebar:
    st.title('OK-AGO');st.caption('Small Tools, Better Days.');st.write(u)
    if st.button('ログアウト'):
        db('DELETE FROM ago_sessions WHERE token=%s',(digest(token),));st.session_state.clear();cm.delete('ago_session');st.rerun()
    with st.expander('パスワード変更'):
        old=st.text_input('現在のPW',type='password');new=st.text_input('新PW',type='password')
        if st.button('変更'):
            h=db('SELECT pw FROM ago_users WHERE name=%s',(u,),True)[0][0]
            if verify(old,h) and len(new)>=12:db('UPDATE ago_users SET pw=%s WHERE name=%s',(ph.hash(new),u));db('DELETE FROM ago_sessions WHERE name=%s',(u,));st.rerun()
            else:st.error('入力を確認してください')
    if st.button('ホーム'):st.session_state.page='ホーム';st.rerun()
menus=['カレンダー','アラーム','ストップウォッチ','タイマー','電卓','チャット','メモ帳','共有','アカウント設定']+(['管理者'] if u==ADMIN else [])
page=st.session_state.get('page','ホーム')
if page=='ホーム':
    unread=[r for r in messages() if r[1]!=u and r[0] not in read_ids()]
    requests=db('SELECT sender FROM ago_links WHERE receiver=%s AND NOT accepted',(u,),True)
    st.button('通知を更新',key='refresh_home')
    st.title('OK-AGO');st.caption('Small Tools, Better Days.')
    for i in range(0,len(menus),2):
        for col,m in zip(st.columns(2),menus[i:i+2]):
            if col.button(m+(f'  🔴 {len(unread)}' if m=='チャット' and unread else f'  🔴 {len(requests)}' if m=='共有' and requests else ''),use_container_width=True):st.session_state.page=m;st.rerun()
    st.subheader('通知')
    for _,o,d,_,_ in reversed(unread):st.info(f'{o}：チャット — {d["text"][:100]}')
    for (o,) in requests:st.info(f'{o}：共有申請')
    if not unread and not requests:st.caption('新着通知はありません')
    st.stop()
if st.button('⌂ ホームへ戻る',use_container_width=True):st.session_state.page='ホーム';st.rerun()
st.title(page)
if page=='アカウント設定':
    d=profile(u);st.markdown('<style>.avatar{width:90px;height:90px;border-radius:50%;object-fit:cover}</style>'+avatar(u),unsafe_allow_html=True)
    photo=st.file_uploader('顔写真',type=['jpg','jpeg','png','webp']);status=st.text_input('ひとこと',d.get('status',''),max_chars=100);remove=st.checkbox('写真を削除')
    if st.button('保存'):
        try:
            pic=d.get('photo','')
            if photo and not remove:
                if photo.size>5_000_000:raise ValueError('画像は5MB以下にしてください')
                im=ImageOps.exif_transpose(Image.open(photo)).convert('RGB');im.thumbnail((256,256));buf=io.BytesIO();im.save(buf,format='JPEG',quality=85);pic=base64.b64encode(buf.getvalue()).decode()
            put('profile',dict(photo='' if remove else pic,status=status),hashlib.sha256(('profile:'+u).encode()).hexdigest());st.rerun()
        except Exception:st.error('画像を確認してください（5MB以下）')
elif page=='共有':
    target=st.text_input('共有したいユーザ名')
    if st.button('申請') and target!=u:
        if db('SELECT 1 FROM ago_users WHERE name=%s',(target,),True):db('INSERT INTO ago_links VALUES(%s,%s,false) ON CONFLICT DO NOTHING',(u,target));st.success('申請しました')
        else:st.error('ユーザが見つかりません')
    for a,b,ok in db('SELECT * FROM ago_links WHERE sender=%s OR receiver=%s',(u,u),True):
        c,d,e=st.columns(3);c.write(f'{a} → {b} '+('承認済' if ok else '申請中'))
        if b==u and not ok and d.button('承認',key=a+b):db('UPDATE ago_links SET accepted=true WHERE sender=%s AND receiver=%s',(a,b));st.rerun()
        if e.button('解除 / 拒否',key='del'+a+b):db('DELETE FROM ago_links WHERE (sender=%s AND receiver=%s) OR (sender=%s AND receiver=%s)',(a,b,b,a));st.rerun()
elif page=='チャット':
    if st.session_state.get('chat_members'):
        members=st.session_state.chat_members
        if st.button('‹ チャット一覧'):st.session_state.pop('chat_members');st.rerun()
        st.subheader(' / '.join(x for x in members if x!=u));st.button('新着を更新');chat(members)
    else:
        st.button('新着を更新')
        history=messages();seen=read_ids();rooms={r[4]:r for r in history if not r[2].get('event')}
        counts={}
        for i,o,d,m,r in history:
            if o!=u and i not in seen:counts[r]=counts.get(r,0)+1
        with st.expander('＋ 新規チャット'):
            chosen=st.multiselect('相手（複数選択でグループ）',peers())
            if st.button('部屋を開く') and chosen:st.session_state.chat_members=chosen;st.rerun()
        query=st.text_input('チャットを検索',placeholder='名前・最新メッセージ')
        for rid,(_,o,d,members,_) in reversed(list(rooms.items())):
            label=' / '.join(x for x in members if x!=u);n=counts.get(rid,0)
            if query.casefold() not in (label+' '+d['text']).casefold():continue
            with st.container(border=True):
                st.caption(d['at'][:16].replace('T',' ')+'  ·  '+('グループ' if len(members)>2 else '個人'))
                if st.button(label+(f'  🔴 {n}' if n else ''),key=rid,use_container_width=True):st.session_state.chat_members=members;st.rerun()
                st.caption(o+'：'+d['text'][:100])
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
    st.dataframe(pd.DataFrame(db('SELECT at,actor,action FROM ago_logs ORDER BY at DESC LIMIT 500',fetch=True),columns=['日時','ユーザ名','操作内容']),hide_index=True,use_container_width=True)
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
    palette=['#176b59','#345ca8','#a34d27','#8553a1','#a02d58','#526b24','#087c91']
    owners=sorted({o for _,o,_ in rows}|{u});colors={o:palette[j%len(palette)] for j,o in enumerate(owners)}
    st.markdown(' '.join(f'<span style="background:{colors[o]};color:white;padding:3px 7px;border-radius:5px">{html.escape(o)}</span>' for o in owners),unsafe_allow_html=True)
    for c,w in zip(st.columns(7),['月','火','水','木','金','土','日']):c.caption(w)
    for week in calendar.Calendar().monthdatescalendar(month.year,month.month):
        for c,day in zip(st.columns(7),week):
            if c.button(str(day.day),key=str(day),disabled=day.month!=month.month,use_container_width=True):st.session_state.day=day;st.rerun()
            if day.month==month.month:
                c.markdown(''.join(f'<div style="background:{colors[o]};color:white;font-size:11px;line-height:1.3;padding:3px;margin:2px 0;border-radius:4px;overflow-wrap:anywhere">{html.escape(d["title"])}</div>' for _,o,d in rows if occurs(d,day)),unsafe_allow_html=True)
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
    components.html("""<style>body{margin:0;font-family:sans-serif}#calc{max-width:420px;margin:auto;background:#172c36;padding:12px;border-radius:16px}#screen{color:white;text-align:right;font-size:34px;padding:16px;overflow-wrap:anywhere;min-height:50px}.keys{display:grid;grid-template-columns:repeat(4,1fr);gap:7px}button{border:0;border-radius:10px;background:#e2e8f0;color:#172c36;font-size:24px;height:58px;cursor:pointer}button.op{background:#e2bd82}</style><div id="calc"><div id="screen">0</div><div class="keys" id="keys"></div></div><script>let value='0',acc=null,op=null,fresh=true;const screen=document.getElementById('screen');function apply(){let n=Number(value);if(acc===null)return n;return op==='+'?acc+n:op==='−'?acc-n:op==='×'?acc*n:acc/n}function press(k){if(k==='AC'){value='0';acc=null;op=null;fresh=true}else if(k==='⌫'){value=value.slice(0,-1)||'0'}else if(k==='±'){value=String(-Number(value))}else if(k==='%'){value=String(Number(value)/100)}else if(['+','−','×','÷','='].includes(k)){if(!fresh||k==='=')value=String(apply());acc=k==='='?null:Number(value);op=k==='='?null:k;fresh=true}else{if(fresh||!Number.isFinite(Number(value))){value='0';fresh=false}if(k==='.'&&!value.includes('.'))value+='.';else if(k!=='.'&&value.length<16)value=value==='0'?k:value+k}screen.textContent=value}for(let k of ['AC','±','%','÷','7','8','9','×','4','5','6','−','1','2','3','+','⌫','0','.','=']){let b=document.createElement('button');b.textContent=k;if(['÷','×','−','+','='].includes(k))b.className='op';b.onclick=()=>press(k);keys.appendChild(b)}</script>""",height=430)
elif page in ['アラーム','タイマー','ストップウォッチ']:
    CLOCK_HTML='<style>body{margin:0;font-family:-apple-system,BlinkMacSystemFont,sans-serif;color:white}main{background:#151515;border-radius:22px;padding:18px;max-width:480px;margin:auto}#face{position:relative;margin:14px auto;width: min(72vw,260px);aspect-ratio:1;display:grid;place-items:center}svg{position:absolute;width:100%;height:100%;transform:rotate(-90deg)}#display{font-size:clamp(30px,9vw,49px);font-weight:300;font-variant-numeric:tabular-nums;z-index:1}#inputs{display:flex;justify-content:center;gap:12px}label{text-align:center;font-size:13px;color:#bbb}input{display:block;width:65px;background:#292929;color:white;border:0;border-radius:10px;padding:10px;font-size:24px;text-align:center}nav{display:flex;justify-content:space-between;margin:18px 0}button{border:0;border-radius:50%;width:78px;height:78px;font-size:15px;background:#343434;color:white;cursor:pointer}#start{background:#153b26;color:#63e68c}#start.running{background:#49201e;color:#ff746b}#laps{max-height:105px;overflow:auto}#laps div{display:flex;justify-content:space-between;border-top:1px solid #444;padding:7px}small{color:#aaa} [hidden]{display:none!important}</style><main><div id="inputs"><label>時間<input id="hrs" type="number" min="0" max="99" value="0"></label><label>分<input id="mins" type="number" min="0" max="59" value="5"></label><label>秒<input id="secs" type="number" min="0" max="59" value="0"></label></div><div id="face"><svg viewBox="0 0 100 100"><circle cx="50" cy="50" r="46" fill="none" stroke="#353535" stroke-width="3"/><circle id="ring" cx="50" cy="50" r="46" fill="none" stroke="#ff9f0a" stroke-width="3" stroke-linecap="round" stroke-dasharray="289"/></svg><div id="display">00:00</div></div><nav><button id="left">リセット</button><button id="start">開始</button></nav><div id="laps"></div><small id="hint"></small></main><script>const mode=__MODE__,alarms=__ALARMS__,timer=mode===\'タイマー\',alarm=mode===\'アラーム\';let running=false,elapsed=0,base=0,duration=0,ctx,seen=new Set(),lapCount=0,lastLap=0;const $=id=>document.getElementById(id),start=$(\'start\'),left=$(\'left\'),inputs=$(\'inputs\'),display=$(\'display\'),ring=$(\'ring\'),laps=$(\'laps\');inputs.hidden=!timer;function sound(){if(!ctx)return;for(let i=0;i<3;i++){let o=ctx.createOscillator(),g=ctx.createGain();o.connect(g);g.connect(ctx.destination);o.frequency.value=880;g.gain.value=.12;o.start(ctx.currentTime+i*.45);o.stop(ctx.currentTime+i*.45+.3)}}function total(){return elapsed+(running?Date.now()-base:0)}function fmt(ms,cs=false){let n=Math.max(0,ms),s=Math.floor(n/1000),p=x=>String(x).padStart(2,\'0\');return (s>=3600?p(Math.floor(s/3600))+\':\':\'\')+p(Math.floor(s/60)%60)+\':\'+p(s%60)+(cs?\'.\'+p(Math.floor(n/10)%100):\'\')}function refresh(){start.textContent=alarm?(running?\'停止\':\'有効化\'):running?\'停止\':elapsed?\'再開\':\'開始\';start.classList.toggle(\'running\',running);left.textContent=alarm?\'試聴\':!timer&&running?\'ラップ\':\'リセット\';inputs.hidden=!timer||running||elapsed>0}start.onclick=()=>{ctx=ctx||new AudioContext();ctx.resume();if(running){elapsed=total();running=false}else{if(timer&&!elapsed){let val=(id,max)=>Math.min(max,Math.max(0,Math.floor(Number($(id).value)||0)));duration=(val(\'hrs\',99)*3600+val(\'mins\',59)*60+val(\'secs\',59))*1000;if(!duration)return}base=Date.now();running=true}refresh()};left.onclick=()=>{if(alarm){ctx=ctx||new AudioContext();ctx.resume().then(sound);return}if(!timer&&running){let t=total(),row=document.createElement(\'div\');row.innerHTML=\'<span>ラップ \'+(++lapCount)+\'</span><span>\'+fmt(t-lastLap,true)+\'</span>\';laps.prepend(row);lastLap=t}else{running=false;elapsed=0;duration=0;lastLap=0;lapCount=0;laps.textContent=\'\';refresh()}};$(\'hint\').textContent=alarm?\'この画面を開いた状態で有効化してください。\':timer?\'終了時に音が鳴ります。この画面を開いてください。\':\'ラップごとの経過時間を記録できます。\';function tick(){let e=total();if(alarm){let d=new Date(),t=new Intl.DateTimeFormat(\'en-GB\',{timeZone:\'Asia/Tokyo\',hour:\'2-digit\',minute:\'2-digit\',hourCycle:\'h23\'}).format(d),day=[\'Mon\',\'Tue\',\'Wed\',\'Thu\',\'Fri\',\'Sat\',\'Sun\'].indexOf(new Intl.DateTimeFormat(\'en-US\',{timeZone:\'Asia/Tokyo\',weekday:\'short\'}).format(d));display.textContent=t;if(running)for(let a of alarms){let k=d.toDateString()+a.time;if(t===a.time&&(!a.days.length||a.days.includes(day))&&!seen.has(k)){seen.add(k);sound()}}}else if(timer){let remain=duration?Math.max(0,duration-e):((+ $(\'hrs\').value*3600+ +$(\'mins\').value*60+ +$(\'secs\').value)*1000);display.textContent=fmt(Math.ceil(remain/1000)*1000);ring.style.strokeDashoffset=duration?289*(1-remain/duration):0;if(running&&e>=duration){running=false;elapsed=duration;sound();refresh();start.textContent=\'完了\';start.disabled=true}}else{display.textContent=fmt(e,true);ring.style.strokeDashoffset=289*(1-(e%60000)/60000)}};left.addEventListener(\'click\',()=>{if(!running)start.disabled=false});refresh();setInterval(tick, timer||alarm?100:30);tick()</script>'
    alarms=[]
    if page=='アラーム':
        with st.expander('＋ アラームを追加'):
            with st.form('alarmnew'):
                t=st.time_input('時刻');label=st.text_input('ラベル','アラーム');days=st.multiselect('繰り返し（空欄は毎日）',list(range(7)),format_func=lambda x:'月火水木金土日'[x])
                if st.form_submit_button('保存'):put('alarm',dict(time=t.strftime('%H:%M'),days=days,label=label,enabled=True));st.rerun()
        for i,o,d in items('alarm'):
            if o!=u:continue
            with st.container(border=True):
                c,e=st.columns([3,1]);c.markdown(f'<div style="background:#171717;color:white;font-size:38px;padding:8px;border-radius:12px">{html.escape(d["time"])}</div>',unsafe_allow_html=True);c.caption(d.get('label','アラーム')+' · '+(''.join('月火水木金土日'[x] for x in d['days']) or '毎日'))
                enabled=e.toggle('オン',value=d.get('enabled',True),key='on'+i)
                if enabled!=d.get('enabled',True):put('alarm',{**d,'enabled':enabled},i);st.rerun()
                if enabled:alarms.append(d)
                with st.expander('編集 / 削除'):
                    with st.form('alarmedit'+i):
                        t=st.time_input('時刻',datetime.strptime(d['time'],'%H:%M').time());label=st.text_input('ラベル',d.get('label','アラーム'));days=st.multiselect('繰り返し',list(range(7)),default=d['days'],format_func=lambda x:'月火水木金土日'[x])
                        if st.form_submit_button('保存'):put('alarm',dict(time=t.strftime('%H:%M'),days=days,label=label,enabled=enabled),i);st.rerun()
                    if st.button('削除',key=i):delete(i)
    components.html(CLOCK_HTML.replace('__MODE__',json.dumps(page)).replace('__ALARMS__',json.dumps(alarms).replace('<','\\u003c')),height=540)
