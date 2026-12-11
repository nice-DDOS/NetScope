"""Lecture 13: bilingual Tkinter dashboard; background worker + queue + after."""
import csv
import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import ttk, filedialog, messagebox
import agent
from security import EVENT_TYPES, token_from_env, validate_ip

AR = {'Overview':'نظرة عامة','Refresh':'تحديث','Run local check':'فحص الاتصال المحلي',
      'Capture loopback':'التقاط محلي','Import own PCAP':'استيراد ملف محلي','Export CSV':'تصدير CSV','Source IP':'عنوان المصدر',
      'Event type':'نوع الحدث','Search':'بحث','Time (UTC)':'الوقت','Details':'التفاصيل',
      'Ready':'جاهز','Working':'جارٍ العمل','Failed':'فشل','Completed':'اكتمل',
      'Local collector':'المجمّع المحلي','Security events':'الأحداث الأمنية',
      'Authentication alerts':'تنبيهات المصادقة','Recent events':'الأحداث الأخيرة',
      'All':'الكل','TLS connection verified':'تم التحقق من الاتصال المشفر',
      'Unknown / not checked':'غير مفحوص','Rejected or unavailable':'مرفوض أو غير متاح',
      'Light':'فاتح','Dark':'داكن','Top talkers':'أكثر المصادر نشاطاً','Language':'اللغة',
      'Start monitoring':'بدء المراقبة','Stop monitoring':'إيقاف المراقبة','Appearance':'المظهر','Local only · 127.0.0.1':'محلي فقط · 127.0.0.1'}


class App(tk.Tk):
    def __init__(self, port=8443, ca='certs/ca.pem', database='security_log.db'):
        super().__init__()
        self.port, self.ca, self.database = port, Path(ca), database
        self.title('NetScope Secure | NEPR305')
        self.geometry('1060x690'); self.minsize(850,570)
        self.lang = tk.StringVar(value='English'); self.theme = tk.StringVar(value='Light')
        self.ip = tk.StringVar(); self.kind = tk.StringVar(value='All')
        self.status = tk.StringVar(value='Ready'); self.tls = 'Unknown / not checked'
        self.jobs = queue.Queue(maxsize=1); self.busy = False; self.monitoring = False; self.rows = []; self.all_rows = []
        self.style = ttk.Style(self); self.style.theme_use('clam')
        self.build(); self.after(100,self.poll); self.after(5000,self.auto_refresh)
        self.refresh()

    def tr(self, text):
        return AR.get(text,text) if self.lang.get()=='العربية' else text

    def build(self):
        for w in self.winfo_children(): w.destroy()
        dark = self.theme.get()=='Dark'
        bg, panel, ink, accent = ('#202a35','#293747','#edf3fa','#9ccaff') if dark else ('#e7edf4','#ffffff','#142b43','#23649b')
        self.configure(bg=bg)
        self.style.configure('.',font=('Segoe UI',10),background=bg,foreground=ink)
        self.style.configure('TButton',padding=7)
        self.style.configure('TEntry',fieldbackground=panel,foreground=ink)
        self.style.configure('TCombobox',fieldbackground=panel,foreground=ink)
        self.style.map('TCombobox',fieldbackground=[('readonly',panel)],foreground=[('readonly',ink)])
        self.style.configure('Treeview',background=panel,fieldbackground=panel,foreground=ink,rowheight=29)
        self.style.configure('Treeview.Heading',background=bg,foreground=ink)
        self.style.map('Treeview',background=[('selected',accent)],foreground=[('selected','#ffffff' if not dark else '#142b43')])
        self.style.configure('Title.TLabel',font=('Segoe UI',21,'bold'),foreground=accent)
        root=ttk.Frame(self,padding=16); root.pack(fill='both',expand=True)
        bar=ttk.Frame(root); bar.pack(fill='x')
        ttk.Label(bar,text='NetScope Secure',style='Title.TLabel').pack(side='left')
        for key,var,values in [('Appearance',self.theme,('Light','Dark')),('Language',self.lang,('English','العربية'))]:
            cb=ttk.Combobox(bar,textvariable=var,values=values,state='readonly',width=9)
            cb.pack(side='right',padx=5); ttk.Label(bar,text=self.tr(key)).pack(side='right')
            cb.bind('<<ComboboxSelected>>',lambda _: self.build())
        ttk.Label(root,text='NEPR305  |  Secure Network Monitoring  |  '+self.tr('Local only · 127.0.0.1')).pack(anchor='w',pady=(3,12))
        cards=ttk.Frame(root); cards.pack(fill='x',pady=(0,12))
        self.stats=[]
        for name in ('Local collector','Security events','Authentication alerts'):
            f=ttk.LabelFrame(cards,text=self.tr(name),padding=10); f.pack(side='left',fill='both',expand=True,padx=(0,6))
            l=ttk.Label(f,text='—',font=('Segoe UI',12,'bold')); l.pack(anchor='w'); self.stats.append(l)
        row=ttk.Frame(root); row.pack(fill='x',pady=4)
        self.buttons=[]
        for name,fn in [('Run local check',self.check),('Stop monitoring' if self.monitoring else 'Start monitoring',self.toggle_monitor),('Refresh',self.refresh),('Export CSV',self.export)]:
            b=ttk.Button(row,text=self.tr(name),command=fn); b.pack(side='left',padx=(0,6)); self.buttons.append(b)
        extra=ttk.Frame(root); extra.pack(fill='x',pady=2)
        for name,fn in [('Capture loopback',self.capture),('Import own PCAP',self.import_capture)]:
            b=ttk.Button(extra,text=self.tr(name),command=fn); b.pack(side='left',padx=(0,6)); self.buttons.append(b)
        filters=ttk.Frame(root); filters.pack(fill='x',pady=8)
        ttk.Label(filters,text=self.tr('Source IP')).pack(side='left'); ttk.Entry(filters,textvariable=self.ip,width=18).pack(side='left',padx=6)
        ttk.Label(filters,text=self.tr('Event type')).pack(side='left'); ttk.Combobox(filters,textvariable=self.kind,values=('All',)+EVENT_TYPES,state='readonly',width=16).pack(side='left',padx=6)
        search=ttk.Button(filters,text=self.tr('Search'),command=self.refresh); search.pack(side='left'); self.buttons.append(search)
        frame=ttk.LabelFrame(root,text=self.tr('Recent events')+' (max 500)',padding=7); frame.pack(fill='both',expand=True)
        self.tree=ttk.Treeview(frame,columns=('id','time','ip','type','details'),show='headings')
        for col,label,width in zip(('id','time','ip','type','details'),('ID','Time (UTC)','Source IP','Event type','Details'),(45,180,125,125,360)):
            self.tree.heading(col,text=self.tr(label)); self.tree.column(col,width=width,minwidth=40)
        y=ttk.Scrollbar(frame,orient='vertical',command=self.tree.yview); x=ttk.Scrollbar(frame,orient='horizontal',command=self.tree.xview)
        self.tree.configure(yscrollcommand=y.set,xscrollcommand=x.set); x.pack(side='bottom',fill='x'); y.pack(side='right',fill='y'); self.tree.pack(fill='both',expand=True)
        self.summary=ttk.Label(root,text=''); self.summary.pack(anchor='w',pady=5)
        ttk.Label(root,textvariable=self.status).pack(anchor='w')
        self.render(); self.set_buttons()

    def set_buttons(self):
        for b in self.buttons: b.state(['disabled'] if self.busy else ['!disabled'])

    def start(self, fn):
        if self.busy: return
        self.busy=True; self.status.set(self.tr('Working')); self.set_buttons()
        def worker():
            try: self.jobs.put((True,fn()))
            except Exception: self.jobs.put((False,None))
        threading.Thread(target=worker,daemon=True).start()

    def fetch(self, ip, kind):
        token=token_from_env()
        _, result=agent.request(self.port,self.ca,token,'/api/events')
        from urllib.parse import urlencode
        q=urlencode({'source_ip':ip,'event_type':kind})
        _, filtered=agent.request(self.port,self.ca,token,'/api/events?'+q)
        return result['events'],filtered['events']

    def filter_values(self):
        value=self.ip.get().strip()
        return validate_ip(value) if value else '', '' if self.kind.get()=='All' else self.kind.get()

    def refresh(self):
        if self.busy: return
        try: ip,kind=self.filter_values()
        except ValueError:
            # Send invalid filter to collector so it can reject and log it, rather than silently accepting it.
            ip,kind=self.ip.get().strip(),'' if self.kind.get()=='All' else self.kind.get()
        self.start(lambda:self.fetch(ip,kind))

    def check(self):
        try: ip,kind=self.filter_values()
        except ValueError: return self.refresh()
        def job():
            agent.check_connection(self.port,self.ca,token_from_env())
            return self.fetch(ip,kind)
        self.start(job)

    def capture(self):
        try: ip,kind=self.filter_values()
        except ValueError:return self.refresh()
        def job():
            agent.capture_loopback(self.port,self.ca,token_from_env())
            return self.fetch(ip,kind)
        self.start(job)

    def import_capture(self):
        path=filedialog.askopenfilename(filetypes=[('PCAP files','*.pcap *.pcapng')])
        if not path: return
        if not messagebox.askyesno('NetScope','Import only a capture from your own loopback lab. Payloads are not stored. Continue?'):return
        try: ip,kind=self.filter_values()
        except ValueError:return self.refresh()
        def job():
            agent.read_local_capture(path,self.port,self.ca,token_from_env())
            return self.fetch(ip,kind)
        self.start(job)

    def poll(self):
        try: ok,data=self.jobs.get_nowait()
        except queue.Empty: pass
        else:
            self.busy=False
            if ok:
                self.all_rows,self.rows=data; self.tls='TLS connection verified'; self.status.set(self.tr('Completed'))
            else:
                self.tls='Rejected or unavailable'; self.status.set(self.tr('Failed'))
            self.render(); self.set_buttons()
        self.after(100,self.poll)

    def render(self):
        self.stats[0].configure(text=self.tr(self.tls)); self.stats[1].configure(text=str(len(self.all_rows)))
        self.stats[2].configure(text=str(sum(row[3]=='AUTH_ALERT' for row in self.all_rows)))
        self.tree.delete(*self.tree.get_children())
        for row in self.rows:self.tree.insert('','end',values=row)
        from collections import Counter
        counts=Counter(row[2] for row in self.all_rows)
        self.summary.configure(text=self.tr('Top talkers')+' (recent): '+', '.join(f'{ip}: {n}' for ip,n in counts.most_common(5)))

    def toggle_monitor(self):
        self.monitoring=not self.monitoring
        self.build()
        if self.monitoring:self.check()

    def auto_refresh(self):
        if not self.busy:
            if self.monitoring:self.check()
            else:self.refresh()
        self.after(5000,self.auto_refresh)

    def export(self):
        path=filedialog.asksaveasfilename(defaultextension='.csv',filetypes=[('CSV','*.csv')])
        if not path:return
        try:
            with open(path,'w',encoding='utf-8-sig',newline='') as f:
                writer=csv.writer(f); writer.writerow(['id','timestamp','source_ip','event_type','details'])
                # Prevent spreadsheet formula interpretation of untrusted cells.
                for row in self.rows:writer.writerow([("'"+v if isinstance(v,str) and v.startswith(('=','+','-','@')) else v) for v in row])
            self.status.set(self.tr('Completed'))
        except OSError:self.status.set(self.tr('Failed'))


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(); p.add_argument('--port',type=int,default=8443); p.add_argument('--ca',default='certs/ca.pem')
    a=p.parse_args(); App(a.port,a.ca).mainloop()
