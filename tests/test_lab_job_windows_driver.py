"""Injected fake native exports; inspect real ctypes marshaling without DLLs."""
import ctypes as c
from dataclasses import replace
import unittest
from unittest.mock import patch

from purposeguard import lab_job_windows as m

EXE = r"C:\Pinned Python\python.exe"
ROOT = r"C:\Windows"
FREQ = 1_000_000
ARM = 100_000
BIND = m._Trial(b"A"*16,b"B"*16,b"C"*16,FREQ,ARM)
CURRENT = 2**64-1
PASS = object()


def out(ptr,value):
    ptr._obj.value=value


class World:
    def __init__(self):
        self.tick=ARM
        self.calls=[]
        self.fault={}
        self.tables={1:{},2:{}}
        self.next={1:1000,2:2000}
        self.job={"flags":0,"limit":0,"total":0,"active":0}
        self.guardian={"done":False,"code":0}
        self.child={"done":False,"code":0}
        self.rg={"data":bytearray(),"eof":False}
        self.gr={"data":bytearray(),"eof":False}
        self.pipes=[]
        self.attr={}
        self.launch=None

    def add(self,role,kind,obj,flags=0,value=None):
        if value is None:
            value=self.next[role];self.next[role]+=1
        assert value not in self.tables[role]
        self.tables[role][value]=(kind,obj,flags)
        return value

    def entry(self,role,h,kind=None):
        value=self.tables[role][h]
        if kind is not None: assert value[0]==kind,(role,h,value[0],kind)
        return value

    def complete_child(self, data=m.MARKER, stderr=b"", code=0):
        assert self.job["total"]==1 and self.job["active"]==1
        self.child.update(done=True,code=code);self.job["active"]=0
        self.pipes[0]["data"].extend(data);self.pipes[0]["eof"]=True
        self.pipes[1]["data"].extend(stderr);self.pipes[1]["eof"]=True
        self.tick+=500_000


class Fake:
    def __init__(self,w,role):
        self.w,self.role,self.error=w,role,0
        self.max_read=None

    def event(self,name,*args):
        self.w.calls.append((self.role,name,args))
        fault=self.w.fault.get((self.role,name),PASS)
        if isinstance(fault,BaseException): raise fault
        return fault(*args) if callable(fault) else fault

    def QueryPerformanceFrequency(self,p):
        f=self.event("QueryPerformanceFrequency")
        if f is not PASS:return f
        out(p,FREQ);return 1

    def QueryPerformanceCounter(self,p):
        f=self.event("QueryPerformanceCounter")
        if f is not PASS:return f
        self.error=0  # last_error must have been collected before QPC
        self.w.tick+=1000;out(p,self.w.tick);return 1

    def GetCurrentProcess(self):
        f=self.event("GetCurrentProcess")
        return CURRENT if f is PASS else f

    def GetHandleInformation(self,h,p):
        f=self.event("GetHandleInformation",h)
        if f is not PASS:return f
        out(p,self.w.entry(self.role,h)[2]);return 1

    def SetHandleInformation(self,h,mask,flags):
        f=self.event("SetHandleInformation",h,mask,flags)
        if f is not PASS:return f
        kind,obj,old=self.w.entry(self.role,h)
        assert mask==1 and flags==0
        self.w.tables[self.role][h]=(kind,obj,old & ~mask)
        return 1

    def CreateJobObjectW(self,attrs,name):
        f=self.event("CreateJobObjectW",attrs,name)
        if f is not PASS:return f
        assert self.role==1 and attrs is name is None
        return self.w.add(1,"setup",self.w.job)

    def SetInformationJobObject(self,h,cls,ptr,size):
        f=self.event("SetInformationJobObject",h,cls,size)
        if f is not PASS:return f
        assert self.role==1 and cls==9 and size==144
        self.w.entry(1,h,"setup")
        v=ptr._obj
        expected=m.EXTENDED_LIMIT()
        expected.BasicLimitInformation.LimitFlags=8
        expected.BasicLimitInformation.ActiveProcessLimit=1
        assert bytes(v)==bytes(expected)
        self.w.job.update(flags=8,limit=1)
        return 1

    def QueryInformationJobObject(self,h,cls,ptr,size,length):
        f=self.event("QueryInformationJobObject",h,cls,size)
        if f is not PASS:return f
        _,job,_=self.w.entry(1,h,"query")
        assert self.role==1 and job is self.w.job
        if cls==9:
            assert size==144
            ptr._obj.BasicLimitInformation.LimitFlags=job["flags"]
            ptr._obj.BasicLimitInformation.ActiveProcessLimit=job["limit"]
        else:
            assert cls==1 and size==48
            ptr._obj.TotalProcesses=job["total"];ptr._obj.ActiveProcesses=job["active"]
        out(length,size);return 1

    def DuplicateHandle(self,source_proc,source,target_proc,dest,rights,inherit,options):
        f=self.event("DuplicateHandle",source_proc,source,target_proc,rights,inherit,options)
        if f is not PASS:return f
        assert self.role==1 and inherit==options==0
        if rights==4:
            assert source_proc==target_proc==CURRENT
            _,job,_=self.w.entry(1,source,"setup")
            h=self.w.add(1,"query",job)
        elif rights==1:
            assert source_proc==CURRENT
            self.w.entry(1,target_proc,"guardian")
            _,job,_=self.w.entry(1,source,"setup")
            # Same numeric slot in a DIFFERENT process table is intentional.
            h=self.w.add(2,"assignment",job,value=source)
        else:
            assert rights==0x101000 and target_proc==CURRENT
            self.w.entry(1,source_proc,"guardian")
            _,child,_=self.w.entry(2,source,"child")
            h=self.w.add(1,"observation",child)
        out(dest,h);return 1

    def IsProcessInJob(self,h,job,p):
        f=self.event("IsProcessInJob",h,job)
        if f is not PASS:return f
        assert self.role==1
        self.w.entry(1,h,"observation")
        self.w.entry(1,job,"query")
        out(p,1);return 1

    def CreateFileW(self,path,access,share,attrs,disposition,flags,template):
        f=self.event("CreateFileW",path,access,share,disposition,flags,template)
        if f is not PASS:return f
        assert self.role==2 and path=="NUL" and access==0x80000000 and share==3
        assert attrs._obj.nLength==24 and attrs._obj.bInheritHandle==1
        assert disposition==3 and flags==0x80 and template is None
        return self.w.add(2,"null",{},1)

    def CreatePipe(self,rd,wr,attrs,size):
        f=self.event("CreatePipe",size,rd,wr)
        if f is not PASS:return f
        assert self.role==2 and size==4096 and attrs._obj.nLength==24 and attrs._obj.bInheritHandle==1
        pipe={"data":bytearray(),"eof":False}
        self.w.pipes.append(pipe)
        out(rd,self.w.add(2,"read",pipe,1));out(wr,self.w.add(2,"write",pipe,1))
        return 1

    def InitializeProcThreadAttributeList(self,ptr,number,flags,size):
        f=self.event("InitializeProcThreadAttributeList",ptr,number,flags,size)
        if f is not PASS:return f
        assert self.role==2 and number==2 and flags==0
        if ptr is None:
            out(size,256);self.error=122;return 0
        assert ptr.value%8==0 and size._obj.value==256
        self.w.attr[ptr.value]={};return 1

    def UpdateProcThreadAttribute(self,ptr,flags,key,value,size,previous,returned):
        f=self.event("UpdateProcThreadAttribute",key,size,flags,previous,returned)
        if f is not PASS:return f
        assert self.role==2 and flags==0 and previous is returned is None
        n=1 if key==0x2000d else 3
        assert key in (0x2000d,0x20002) and size==n*8
        values=tuple(c.cast(value,c.POINTER(m.H*n)).contents)
        self.w.attr[ptr.value][key]=values
        return 1

    def DeleteProcThreadAttributeList(self,ptr):
        f=self.event("DeleteProcThreadAttributeList",ptr.value)
        if f is not PASS:return f
        del self.w.attr[ptr.value];return None

    def GetSystemWindowsDirectoryW(self,buffer,cap):
        f=self.event("GetSystemWindowsDirectoryW",cap)
        if f is not PASS:return f
        buffer.value=ROOT;return len(ROOT)

    def CreateProcessW(self,app,cmd,pa,ta,inherit,flags,env,cwd,start,info):
        f=self.event("CreateProcessW",app,cmd,pa,ta,inherit,flags,env,cwd,start,info)
        if f is not PASS:return f
        assert self.role==2 and app.value==EXE and pa is ta is None and inherit==1
        assert flags==0x08080400 and cwd.value==r"C:\Pinned Python"
        expected='SystemRoot='+ROOT+'\0WINDIR='+ROOT+'\0\0'
        assert c.wstring_at(env,len(expected))==expected
        assert cmd.value=='"'+EXE+'" -I -S -B -c "'+m._CHILD+'"'
        v=c.cast(start,c.POINTER(m.STARTUPINFOEXW)).contents
        assert v.StartupInfo.cb==112 and v.StartupInfo.dwFlags==256
        std=(v.StartupInfo.hStdInput,v.StartupInfo.hStdOutput,v.StartupInfo.hStdError)
        attrs=self.w.attr[v.lpAttributeList]
        assert attrs[0x20002]==std and len(attrs[0x2000d])==1
        self.w.entry(2,attrs[0x2000d][0],"assignment")
        self.w.entry(2,std[0],"null")
        self.w.entry(2,std[1],"write");self.w.entry(2,std[2],"write")
        assert all(self.w.entry(2,h)[2]==1 for h in std)
        assert self.w.job["total"]==0 and self.w.job["active"]==0
        self.w.job.update(total=1,active=1)
        pi=info._obj
        pi.hProcess=self.w.add(2,"child",self.w.child)
        pi.hThread=self.w.add(2,"thread",{})
        pi.dwProcessId=123456;pi.dwThreadId=654321
        self.w.launch=(app.value,cmd.value,flags,std,attrs.copy())
        return 1

    def PeekNamedPipe(self,h,buf,n,read,available,left):
        f=self.event("PeekNamedPipe",h,buf,n,read,left)
        if f is not PASS:return f
        kind,obj,_=self.w.entry(self.role,h)
        assert kind in ("read","control_read")
        assert buf is read is left is None and n==0
        if not obj["data"] and obj["eof"]:
            self.error=109;return 0
        out(available,len(obj["data"]));return 1

    def ReadFile(self,h,buf,n,count,overlapped):
        f=self.event("ReadFile",h,n)
        if f is not PASS:return f
        _,obj,_=self.w.entry(self.role,h)
        take=min(n,len(obj["data"]),self.max_read or n)
        data=bytes(obj["data"][:take]);del obj["data"][:take]
        c.memmove(buf,data,take);out(count,take);return 1

    def WriteFile(self,h,buf,n,count,overlapped):
        f=self.event("WriteFile",h,n)
        if f is not PASS:return f
        _,obj,_=self.w.entry(self.role,h,"control_write")
        obj["data"].extend(c.string_at(buf,n));out(count,n);return 1

    def WaitForSingleObject(self,h,ms):
        f=self.event("WaitForSingleObject",h,ms)
        if f is not PASS:return f
        kind,obj,_=self.w.entry(self.role,h)
        assert kind in ("guardian","child","observation") and type(ms) is int and 0<=ms<=1000
        return 0 if obj["done"] else 258

    def GetExitCodeProcess(self,h,p):
        f=self.event("GetExitCodeProcess",h)
        if f is not PASS:return f
        _,obj,_=self.w.entry(self.role,h)
        assert obj["done"]
        out(p,obj["code"]);return 1

    def CloseHandle(self,h):
        f=self.event("CloseHandle",h)
        if f is not PASS:return f
        assert h!=CURRENT
        del self.w.tables[self.role][h];return 1

    def last_error(self):
        self.event("last_error")
        return self.error


def owner(ledger,kind,value):
    ledger.begin(kind);return ledger.adopt(value)


class Fixture:
    def __init__(self,image_path=EXE):
        self.w=World()
        self.r_api,self.g_api=Fake(self.w,1),Fake(self.w,2)
        self.rl,self.gl=m._Ledger(),m._Ledger()
        self.guardian=owner(self.rl,"guardian_process",self.w.add(1,"guardian",self.w.guardian,value=101))
        self.r_write=owner(self.rl,"control_write",self.w.add(1,"control_write",self.w.rg,value=102))
        self.r_read=owner(self.rl,"control_read",self.w.add(1,"control_read",self.w.gr,value=103))
        self.g_read=owner(self.gl,"control_read",self.w.add(2,"control_read",self.w.rg,value=201))
        self.g_write=owner(self.gl,"control_write",self.w.add(2,"control_write",self.w.gr,value=202))
        exe=owner(self.gl,"pinned_image",self.w.add(2,"pinned_image",{},value=203))
        dll=owner(self.gl,"pinned_image",self.w.add(2,"pinned_image",{},value=204))
        self.image=m._ImageLease(image_path,exe,dll)
        self.rc=m._Clock(self.r_api,self.rl,BIND,m._R)
        self.gc=m._Clock(self.g_api,self.gl,BIND,m._G)
        self.rf,self.gf=m._Frames(BIND,m._R),m._Frames(BIND,m._G)
        self.r=m._RecorderHandoff(self.rc,self.rf,self.guardian,self.r_read,self.r_write)
        self.g=m._GuardianHandoff(self.gc,self.gf,self.image,self.g_read,self.g_write)

    def deliver(self,sender,raw):
        if sender==1: frames,clock,write,read_clock,read=self.rf,self.rc,self.r_write,self.gc,self.g_read
        else: frames,clock,write,read_clock,read=self.gf,self.gc,self.g_write,self.rc,self.r_read
        m._FrameWrite(frames,raw).write(clock,write)
        receiver=m._Reader("frame",read_clock,read)
        receiver.poll(read_clock,read)
        return receiver.frame()

    def through_grant(self):
        self.g.accept_grant(self.deliver(1,self.r.grant()))

    def through_ack(self):
        self.through_grant()
        self.g.accept_ack(self.deliver(1,self.r.accept_offer(self.deliver(2,self.g.create_offer()))))

    def through_capture(self,data=m.MARKER,stderr=b"",code=0):
        self.through_ack()
        assert not self.g.poll_capture()
        self.w.complete_child(data,stderr,code)
        assert not self.g.poll_capture() # data read, EOF not yet seen on stdout
        assert self.g.poll_capture()

    def finish(self,data=m.MARKER,stderr=b"",code=0):
        self.through_capture(data,stderr,code)
        self.g.accept_finish(self.deliver(1,self.r.settle(self.deliver(2,self.g.seal()))))
        self.w.guardian["done"]=True
        return self.r.finish_guardian()


class NativeHandoffTests(unittest.TestCase):
    def test_fixed_real_marshaling_fake_handoff(self):
        with patch.object(c,"WinDLL",side_effect=AssertionError("native loader"),create=True), \
             patch("subprocess.Popen",side_effect=AssertionError("process")),patch("os.kill",side_effect=AssertionError("kill")):
            f=Fixture()
            self.assertIsNone(f.finish())
        self.assertEqual(f.r.phase,"handoff_complete")
        self.assertEqual(f.g.phase,"finish_received")
        self.assertEqual(f.w.job,{"flags":8,"limit":1,"total":1,"active":0})
        self.assertIsNone(f.rl.pending);self.assertIsNone(f.gl.pending)
        self.assertFalse(f.rl.unavailable or f.gl.unavailable)
        self.assertFalse(f.gl.attributes.initialized)
        self.assertTrue(f.gl.create_attempted)
        self.assertIsNotNone(f.gl.launch_buffers)
        self.assertEqual([o.kind for o in f.rl.owners if o.value is not None],["control_write","control_read"])
        self.assertEqual([o.kind for o in f.gl.owners if o.value is not None],
                         ["control_read","control_write","pinned_image","pinned_image"])
        calls=[(r,n) for r,n,_ in f.w.calls]
        self.assertEqual(calls.count((2,"CreateProcessW")),1)
        self.assertEqual(calls.count((1,"CreateJobObjectW")),1)
        self.assertEqual(calls.count((1,"IsProcessInJob")),1)
        self.assertEqual(calls.count((1,"GetExitCodeProcess")),2) # child + guardian
        self.assertEqual(calls.count((2,"GetExitCodeProcess")),1)
        self.assertEqual(calls.count((1,"QueryInformationJobObject")),4) # limit+3 accounting
        self.assertEqual(calls.count((2,"DeleteProcThreadAttributeList")),1)
        self.assertLess(calls.index((1,"IsProcessInJob")),calls.index((2,"DeleteProcThreadAttributeList")))
        self.assertFalse(any("Terminate" in n or "OpenProcess" in n for _,n in calls))
        self.assertIsNone(m._ACTIVATION_PIN)
        self.assertFalse(m._DRIVER_COMPLETE)

    def test_negative_settled_not_promoted(self):
        for data,err,code,wanted in ((b"wrong",b"",0,"output_mismatch"),(m.MARKER,b"oops",0,"output_mismatch"),
                                     (m.MARKER,b"",9,"child_nonzero")):
            f=Fixture();self.assertEqual(f.finish(data,err,code),wanted)
            self.assertEqual(f.r.phase,"handoff_complete")
            self.assertEqual(f.w.job["active"],0)

    def test_pending_partial_create_and_late_retention(self):
        f=Fixture();f.through_grant()
        def partial(app,cmd,pa,ta,inh,flags,env,cwd,start,info):
            info._obj.hProcess=3000
            return 1
        f.w.fault[(2,"CreateProcessW")]=partial
        with self.assertRaises(m._Failure):f.g.create_offer()
        self.assertEqual(f.gl.pending,"client_create")
        self.assertTrue(any(o.value==3000 and o.kind=="child_process" for o in f.gl.owners))
        self.assertTrue(f.gl.attributes.initialized)
        self.assertIsNotNone(f.gl.launch_buffers)
        self.assertTrue(f.g.failed)
        before=len(f.w.calls)
        with self.assertRaises(m._Failure):f.g.create_offer()
        self.assertEqual(len(f.w.calls),before)
        f=Fixture();f.through_grant()
        old=f.g_api.CreateProcessW
        def late(*args):
            result=old(*args)
            f.w.tick=f.gc.grant+2*FREQ
            return result
        f.g_api.CreateProcessW=late
        with self.assertRaises(m._Failure):f.g.create_offer()
        self.assertIsNone(f.gl.pending)
        self.assertTrue(f.gc.failed)
        self.assertEqual(sum(o.kind in ("child_process","child_thread") for o in f.gl.owners),2)
        self.assertTrue(f.gl.attributes.initialized)
        self.assertIsNotNone(f.gl.launch_buffers)

    def test_partial_pipe_and_unproven_foreign_assignment_sticky(self):
        f=Fixture();f.through_grant()
        def partial(size,rd,wr):
            out(rd,3001);return 1
        f.w.fault[(2,"CreatePipe")]=partial
        with self.assertRaises(m._Failure):f.g.create_offer()
        self.assertEqual(f.gl.pending,"stdout_pipe")
        self.assertTrue(any(o.kind=="stdout_read" and o.value==3001 for o in f.gl.owners))
        self.assertNotIn((2,"CreateProcessW"),[(r,n) for r,n,_ in f.w.calls])
        f=Fixture()
        old=f.r_api.DuplicateHandle
        def lose(sp,s,tp,d,rights,inherit,options):
            if rights==1:raise OSError("private error")
            return old(sp,s,tp,d,rights,inherit,options)
        f.r_api.DuplicateHandle=lose
        with self.assertRaises(m._Failure):f.r.grant()
        self.assertEqual(f.rl.pending,"foreign_assignment")
        self.assertTrue(f.rl.unavailable)
        self.assertIsNone(f.rl.foreign_assignment)
        self.assertEqual(f.rf.next,1)

    def test_false_membership_early_exit_or_wrong_ack_never_seals(self):
        for mode in ("member","early"):
            f=Fixture();f.through_grant();offer=f.deliver(2,f.g.create_offer())
            if mode=="member":
                def no_member(h,job,p):out(p,0);return 1
                f.r_api.IsProcessInJob=no_member
            else:
                f.w.complete_child()
            with self.assertRaises(m._Failure):f.r.accept_offer(offer)
            self.assertTrue(f.r.failed)
            self.assertEqual(f.rf.next,3) # grant+offer only
            self.assertTrue(any(o.kind=="child_observation" and o.value is not None for o in f.rl.owners))
        f=Fixture();f.through_grant();offer=f.deliver(2,f.g.create_offer())
        ack=f.deliver(1,f.r.accept_offer(offer))
        data=list(m._FRAME.unpack(ack));data[-3]+=1
        with self.assertRaises(m._Failure):f.g.accept_ack(m._FRAME.pack(*data))
        self.assertTrue(f.g.failed)
        self.assertIsNotNone(f.g.client.process.value)
        self.assertTrue(f.gl.attributes.initialized)

    def test_close_return_false_vs_actor_loss_no_later_closures(self):
        for value,unavailable in ((0,False),(RuntimeError("private"),True)):
            f=Fixture();f.through_grant();offer=f.deliver(2,f.g.create_offer())
            ack=f.deliver(1,f.r.accept_offer(offer))
            before=len(f.w.calls)
            f.w.fault[(2,"CloseHandle")]=value
            with self.assertRaises(m._Failure):f.g.accept_ack(ack)
            closes=[n for r,n,_ in f.w.calls[before:] if r==2 and n=="CloseHandle"]
            self.assertEqual(len(closes),1 if unavailable else 3)
            self.assertEqual(f.gl.unavailable,unavailable)
            self.assertTrue(f.g.failed)
            self.assertIsNotNone(f.g.assignment.value)

    def test_codec_exact_binding_order_role_echo_and_deadline(self):
        for idx,bad in ((0,b"BAD!"),(1,2),(2,2),(3,2),(4,2),(5,b"Z"*16),
                        (6,b"Z"*16),(7,b"Z"*16),(8,FREQ+1),(9,ARM+1),
                        (10,ARM+6*FREQ),(11,0),(12,1),(13,1)):
            r,g=m._Frames(BIND,m._R),m._Frames(BIND,m._G)
            good=r.send(ARM+10,handle=5)
            data=list(m._FRAME.unpack(good)); data[idx]=bad
            with self.assertRaises(m._Failure):g.receive(m._FRAME.pack(*data),ARM+20)
            self.assertTrue(g.failed)
            with self.assertRaises(m._Failure):g.receive(good,ARM+20)
        for observed in (None,ARM+10,ARM+11,ARM+10*FREQ):
            r,g=m._Frames(BIND,m._R),m._Frames(BIND,m._G)
            raw=r.send(ARM+10,handle=5)
            with self.assertRaises(m._Failure):g.receive(raw,observed)
        r,g=m._Frames(BIND,m._R),m._Frames(BIND,m._G)
        raw=r.send(ARM+10,handle=5);g.receive(raw,ARM+20)
        with self.assertRaises(m._Failure):g.receive(raw,ARM+30)
        self.assertTrue(g.failed)

    def test_frame_partial_peek_eof_and_one_shot_write(self):
        f=Fixture()
        frame=f.r.grant()
        writer=m._FrameWrite(f.rf,frame)
        writer.write(f.rc,f.r_write)
        with self.assertRaises(m._Failure):writer.write(f.rc,f.r_write)
        with self.assertRaises(m._Failure):m._FrameWrite(f.rf,frame)
        f.g_api.max_read=5
        rd=m._Reader("frame",f.gc,f.g_read)
        rd.poll(f.gc,f.g_read)
        with self.assertRaises(m._Failure):rd.frame()
        for _ in range(30):
            if len(rd.data)==m._FRAME.size:break
            rd.poll(f.gc,f.g_read)
        self.assertEqual(rd.frame(),frame)
        with self.assertRaises(m._Failure):rd.frame()
        f=Fixture();rd=m._Reader("frame",f.gc,f.g_read);rd.poll(f.gc,f.g_read)
        self.assertFalse(rd.eof);self.assertEqual(len(rd.data),0)
        f.w.rg["eof"]=True
        with self.assertRaises(m._Failure):rd.poll(f.gc,f.g_read)
        f=Fixture();f.w.rg["data"].extend(b"x"*(m._FRAME.size+1));rd=m._Reader("frame",f.gc,f.g_read)
        with self.assertRaises(m._Failure):rd.poll(f.gc,f.g_read)
        self.assertNotIn((2,"ReadFile"),[(r,n) for r,n,_ in f.w.calls])
        f=Fixture();raw=f.r.grant();w=m._FrameWrite(f.rf,raw)
        f.w.fault[(1,"WriteFile")]=1 # no written count
        with self.assertRaises(m._Failure):w.write(f.rc,f.r_write)
        self.assertTrue(f.rf.failed)

    def test_qpc_cutoffs_and_preseal_accounting_unverified(self):
        f=Fixture();f.w.tick=ARM+6*FREQ
        with self.assertRaises(m._Failure):f.r.grant()
        self.assertNotIn((1,"CreateJobObjectW"),[(r,n) for r,n,_ in f.w.calls])
        f=Fixture();f.through_capture()
        before=sum(n=="QueryInformationJobObject" for _,n,_ in f.w.calls)
        # Premature/seal-free bytes cannot reach post-seal accounting.
        with self.assertRaises(m._Failure):f.r.settle(b"")
        self.assertEqual(sum(n=="QueryInformationJobObject" for _,n,_ in f.w.calls),before)
        f=Fixture();f.through_capture()
        raw=f.deliver(2,f.g.seal())
        f.w.fault[(1,"QueryInformationJobObject")]=1 # untouched length/count canaries
        with self.assertRaises(m._Failure):f.r.settle(raw)
        self.assertTrue(f.r.failed)
        self.assertFalse(f.rc.ticket_closed)

    def test_all_setup_failures_and_one_use_ledger_claims(self):
        for name,value in (("CreateJobObjectW",0),("SetInformationJobObject",0),
                           ("DuplicateHandle",0),("QueryInformationJobObject",1),
                           ("GetHandleInformation",1),("WaitForSingleObject",0),
                           ("GetCurrentProcess",123),("CloseHandle",0)):
            f=Fixture();f.w.fault[(1,name)]=value
            with self.assertRaises(m._Failure):
                f.r.grant()
            self.assertTrue(f.r.failed)
            self.assertEqual(f.rf.next,1)
            self.assertEqual(f.w.job["total"],0)
            before=len(f.w.calls)
            with self.assertRaises(m._Failure):f.r.grant()
            with self.assertRaises(m._Failure):m._RecorderHandoff(f.rc,m._Frames(BIND,m._R),f.guardian,f.r_read,f.r_write)
            with self.assertRaises(m._Failure):m._Clock(f.r_api,f.rl,BIND,m._R)
            self.assertEqual(len(f.w.calls),before)
        f=Fixture();f.through_grant()
        self.assertNotIn(f.rl.foreign_assignment,f.w.tables[1])
        self.assertEqual(f.w.tables[2][f.rl.foreign_assignment][0],"assignment")
        before=len(f.w.calls)
        with self.assertRaises(m._Failure):m._job_setup(f.rc,f.guardian)
        self.assertEqual(len(f.w.calls),before)

    def test_client_preparation_failures_and_pending_attribute_init(self):
        for name,value in (("CreateFileW",0),("CreatePipe",0),("SetHandleInformation",0),
                           ("GetHandleInformation",1),("InitializeProcThreadAttributeList",0),
                           ("UpdateProcThreadAttribute",0),("GetSystemWindowsDirectoryW",32768)):
            f=Fixture();f.through_grant();f.w.fault[(2,name)]=value
            with self.assertRaises(m._Failure):f.g.create_offer()
            self.assertTrue(f.g.failed)
            self.assertNotIn((2,"CreateProcessW"),[(r,n) for r,n,_ in f.w.calls])
            before=len(f.w.calls)
            with self.assertRaises(m._Failure):f.g.create_offer()
            self.assertEqual(len(f.w.calls),before)
        f=Fixture();f.through_grant();old=f.g_api.InitializeProcThreadAttributeList
        def interrupted(ptr,*args):
            if ptr is not None:raise OSError("private")
            return old(ptr,*args)
        f.g_api.InitializeProcThreadAttributeList=interrupted
        with self.assertRaisesRegex(m._Failure,"native_return_unverified"):f.g.create_offer()
        self.assertTrue(f.gl.unavailable)
        self.assertEqual(f.gl.pending,"attribute_init")
        self.assertIsNotNone(f.gl.attributes)
        self.assertTrue(f.gl.pending_buffers)
        self.assertNotIn((2,"DeleteProcThreadAttributeList"),[(r,n) for r,n,_ in f.w.calls])

    def test_failed_or_unreturned_create_does_not_invent_positive_handles(self):
        for status in (0,RuntimeError("private")):
            f=Fixture();f.through_grant()
            def uncertain(app,cmd,pa,ta,inh,flags,env,cwd,start,info):
                info._obj.hProcess=3333;info._obj.hThread=3334
                if isinstance(status,Exception):raise status
                return status
            f.w.fault[(2,"CreateProcessW")]=uncertain
            with self.assertRaises(m._Failure):f.g.create_offer()
            self.assertEqual(f.gl.pending,"client_create")
            self.assertIsNotNone(f.gl.launch_buffers)
            self.assertTrue(f.gl.attributes.initialized)
            self.assertEqual(f.gl.process_info.hProcess,3333)
            self.assertEqual(f.gl.process_info.hThread,3334)
            self.assertFalse(any(o.value in (3333,3334) for o in f.gl.owners))
            self.assertEqual(f.gl.unavailable,isinstance(status,Exception))
        f=Fixture();f.through_grant();old=f.g_api.CreatePipe
        def late(rd,wr,attrs,size):
            result=old(rd,wr,attrs,size);f.w.tick=f.gc.grant+2*FREQ
            return result
        f.g_api.CreatePipe=late
        with self.assertRaises(m._Failure):f.g.create_offer()
        self.assertEqual(sum(o.kind in ("stdout_read","stdout_write") for o in f.gl.owners),2)
        self.assertIsNone(f.gl.pending)
        self.assertTrue(f.gc.failed)

    def test_late_grant_publication_never_entitles_new_admission(self):
        f=Fixture();f.w.tick=ARM+5_700_000;raw=f.r.grant()
        f.w.tick=ARM+6*FREQ-1000
        writer=m._FrameWrite(f.rf,raw)
        with self.assertRaisesRegex(m._Failure,"grant_deadline"):writer.write(f.rc,f.r_write)
        self.assertFalse(f.rf.written)
        self.assertTrue(f.rf.failed)
        self.assertFalse(f.r.remote_admission_possible)
        self.assertFalse(f.r.grant_delivery_uncertain)
        self.assertNotIn((1,"WriteFile"),[(r,n) for r,n,_ in f.w.calls])
        f=Fixture();f.w.tick=ARM+5_700_000;raw=f.r.grant();old=f.r_api.WriteFile
        def late(*args):
            value=old(*args);f.w.tick=ARM+6*FREQ
            return value
        f.r_api.WriteFile=late
        writer=m._FrameWrite(f.rf,raw)
        with self.assertRaises(m._Failure):writer.write(f.rc,f.r_write)
        self.assertFalse(f.rf.written);self.assertTrue(f.rf.failed)
        # The bytes might have been written, but receipt past the original
        # grant cutoff must fail too; no child creation can follow.
        reader=m._Reader("frame",f.gc,f.g_read);reader.poll(f.gc,f.g_read)
        with self.assertRaises(m._Failure):f.g.accept_grant(reader.frame())
        self.assertNotIn((2,"CreateProcessW"),[(r,n) for r,n,_ in f.w.calls])

    def test_qpc_and_exit_outputs_are_not_default_evidence(self):
        for api_name,value in (("QueryPerformanceFrequency",1),("QueryPerformanceFrequency",0),
                               ("QueryPerformanceCounter",1),("QueryPerformanceCounter",0)):
            w=World();fake=Fake(w,1);ledger=m._Ledger();w.fault[(1,api_name)]=value
            with self.assertRaises(m._Failure):m._Clock(fake,ledger,BIND,m._R)
            calls=len(w.calls)
            with self.assertRaises(m._Failure):m._Clock(fake,ledger,BIND,m._R)
            self.assertEqual(len(w.calls),calls)
        f=Fixture();f.through_ack()
        c0=f.gc;child=f.g.client.process
        before=len(f.w.calls)
        with self.assertRaisesRegex(m._Failure,"exit_unverified"):
            c0.exit_code(child,"child_process")
        with self.assertRaises(m._Failure):c0.close_many((child,))
        self.assertNotIn((2,"GetExitCodeProcess"),[(r,n) for r,n,_ in f.w.calls[before:]])
        self.assertNotIn((2,"CloseHandle"),[(r,n) for r,n,_ in f.w.calls[before:]])
        f=Fixture();f.through_capture()
        f.w.fault[(2,"GetExitCodeProcess")]=1 # untouched code canary
        with self.assertRaises(m._Failure):f.g.seal()
        self.assertIsNotNone(f.g.client.process.value)
        self.assertIsNotNone(f.g.assignment.value)
        self.assertFalse(f.g.clock.exit_codes)

    def test_strict_pipe_canaries_caps_and_timestamp_no_return(self):
        for name,value in (("PeekNamedPipe",1),("PeekNamedPipe",0),
                           ("ReadFile",1),("ReadFile",0)):
            f=Fixture();f.w.rg["data"].extend(b"x"*10);reader=m._Reader("frame",f.gc,f.g_read)
            f.w.fault[(2,name)]=value
            with self.assertRaises(m._Failure):reader.poll(f.gc,f.g_read)
            self.assertTrue(reader.failed)
            before=len(f.w.calls)
            with self.assertRaises(m._Failure):reader.poll(f.gc,f.g_read)
            self.assertEqual(len(f.w.calls),before)
        f=Fixture();f.through_ack();f.w.complete_child(b"x"*65)
        with self.assertRaises(m._Failure):f.g.poll_capture()
        self.assertTrue(f.g.failed)
        self.assertFalse(f.g.stdout.eof)
        self.assertIsNotNone(f.g.assignment.value)

    def test_accounting_cannot_be_credited_before_seal_or_retried(self):
        f=Fixture();f.through_ack()
        before=len(f.w.calls)
        with self.assertRaises(m._Failure):
            m._query_job(f.rc,f.r.query)
        self.assertEqual(len(f.w.calls),before)
        f=Fixture();f.through_capture()
        raw=f.deliver(2,f.g.seal())
        f.w.fault[(1,"QueryInformationJobObject")]=1
        with self.assertRaises(m._Failure):f.r.settle(raw)
        self.assertEqual(f.rc.account_stage,2) # one first-settlement attempt
        before=len(f.w.calls)
        with self.assertRaises(m._Failure):m._query_job(f.rc,f.r.query)
        self.assertEqual(len(f.w.calls),before)
        self.assertFalse(f.rc.ticket_closed)

    def test_exact_role_phase_inventories_and_historical_closed_owners(self):
        # Initial recorder must not grant with any extra live capability.
        for kind in ("child_observation","job_query","guardian_process"):
            f=Fixture()
            extra=owner(f.rl,kind,f.w.add(1,"extra",{},value=777))
            before=len(f.w.calls)
            with self.assertRaisesRegex(m._Failure,"owner_inventory_unverified"):f.r.grant()
            self.assertEqual(len(f.w.calls),before)
            self.assertEqual(extra.value,777)
        # Extra guardian assignment/client/thread/pipe/setup objects can
        # never survive a positive seal or even enter a first client create.
        for kind in ("job_assign","child_process","child_thread","stdout_read","job_setup"):
            f=Fixture();f.through_grant()
            extra=owner(f.gl,kind,f.w.add(2,"extra",{},value=777))
            before=len(f.w.calls)
            with self.assertRaisesRegex(m._Failure,"owner_inventory_unverified"):f.g.create_offer()
            self.assertEqual(len(f.w.calls),before)
            self.assertEqual(extra.value,777)
            f=Fixture();f.through_capture()
            extra=owner(f.gl,kind,f.w.add(2,"extra",{},value=777))
            before=len(f.w.calls)
            with self.assertRaisesRegex(m._Failure,"owner_inventory_unverified"):f.g.seal()
            self.assertEqual(len(f.w.calls),before)
            self.assertEqual(extra.value,777)
        for kind in ("child_observation","job_query","guardian_process"):
            f=Fixture();f.through_capture()
            raw=f.deliver(2,f.g.seal())
            extra=owner(f.rl,kind,f.w.add(1,"extra",{},value=777))
            before=len(f.w.calls)
            with self.assertRaisesRegex(m._Failure,"owner_inventory_unverified"):f.r.settle(raw)
            self.assertEqual(len(f.w.calls),before)
            self.assertEqual(extra.value,777)
            f=Fixture();f.through_capture()
            f.g.accept_finish(f.deliver(1,f.r.settle(f.deliver(2,f.g.seal()))))
            f.w.guardian["done"]=True
            extra=owner(f.rl,kind,f.w.add(1,"extra",{},value=777))
            before=len(f.w.calls)
            with self.assertRaisesRegex(m._Failure,"owner_inventory_unverified"):f.r.finish_guardian()
            self.assertEqual(len(f.w.calls),before)
            self.assertEqual(extra.value,777)
        f=Fixture()
        old=owner(f.rl,"closed_historical",f.w.add(1,"extra",{},value=777))
        f.rl.close_known(f.r_api,(old,))
        self.assertIsNone(old.value)
        self.assertIsNone(f.finish()) # closed history differs from live custody

    def test_frame_writer_cannot_bypass_handoff_or_clock_grant_binding(self):
        for tick_offset in (0,5*FREQ):
            f=Fixture()
            raw=f.rf.send(f.rc.last+tick_offset,handle=888)
            before=len(f.w.calls)
            with self.assertRaises(m._Failure):m._FrameWrite(f.rf,raw)
            self.assertEqual(len(f.w.calls),before)
            self.assertTrue(f.rf.failed)
        for delta in (None,-1):
            f=Fixture();raw=f.r.grant()
            f.rc.grant=None if delta is None else f.rc.grant+delta
            before=len(f.w.calls)
            with self.assertRaises(m._Failure):m._FrameWrite(f.rf,raw)
            self.assertEqual(len(f.w.calls),before)
        # Even matching internal fabricated frame/grant fields do not bypass
        # the actual fresh native writer QPC point check (inject bad state).
        f=Fixture();raw=f.r.grant()
        fields=list(m._FRAME.unpack(raw));fields[-4]=f.rc.last+FREQ
        forged=m._FRAME.pack(*fields)
        f.r.outbound=f.rf.last_sent=forged
        f.rf.grant=f.rc.grant=fields[-4]
        before=sum(n=="WriteFile" for _,n,_ in f.w.calls)
        with self.assertRaises(m._Failure):m._FrameWrite(f.rf,forged).write(f.rc,f.r_write)
        self.assertEqual(sum(n=="WriteFile" for _,n,_ in f.w.calls),before)
        self.assertTrue(f.rf.failed)

    def test_live_reader_construction_and_every_poll_bound_to_same_endpoint(self):
        for mode in ("second_local","opposite_role","different_trial_ledger","changed_handle"):
            f=Fixture();raw=f.r.grant();m._FrameWrite(f.rf,raw).write(f.rc,f.r_write)
            f.g_api.max_read=5;reader=m._Reader("frame",f.gc,f.g_read)
            reader.poll(f.gc,f.g_read)
            accepted=bytes(reader.data)
            if mode=="second_local":
                target_clock=f.gc
                target=owner(f.gl,"control_read",f.w.add(2,"control_read",f.w.rg,value=777))
            elif mode=="opposite_role":
                target_clock,target=f.rc,f.r_read
            elif mode=="different_trial_ledger":
                other=Fixture();target_clock,target=other.gc,other.g_read
            else:
                target_clock,target=f.gc,f.g_read
                target.value=778
            before=len(f.w.calls)
            other_before=len(other.w.calls) if mode=="different_trial_ledger" else None
            with self.assertRaises(m._Failure):reader.poll(target_clock,target)
            self.assertEqual(bytes(reader.data),accepted)
            self.assertEqual(len(f.w.calls),before)
            if other_before is not None:self.assertEqual(len(other.w.calls),other_before)
            self.assertTrue(reader.failed)
            self.assertTrue(f.g.failed)
        f=Fixture();f.through_ack()
        f.w.pipes[0]["data"].extend(b"partial")
        f.g.poll_capture()  # real authorized role transition, not direct stream drain
        accepted=bytes(f.g.stdout.data)
        extra=owner(f.gl,"stdout_read",f.w.add(2,"read",f.w.pipes[1],value=777))
        before=len(f.w.calls)
        with self.assertRaises(m._Failure):f.g.stdout.poll(f.gc,extra)
        self.assertEqual(bytes(f.g.stdout.data),accepted)
        self.assertEqual(len(f.w.calls),before)
        self.assertTrue(f.g.stdout.failed)
        self.assertEqual(extra.value,777)

    def test_writer_clock_ledger_control_owner_and_reader_receipt_provenance(self):
        f=Fixture();raw=f.r.grant()
        writer=m._FrameWrite(f.rf,raw)
        other=Fixture();before=len(other.w.calls)
        with self.assertRaises(m._Failure):writer.write(other.rc,other.r_write)
        self.assertEqual(len(other.w.calls),before)
        self.assertFalse(f.rf.written)
        self.assertTrue(f.r.failed)
        f=Fixture();raw=f.r.grant();writer=m._FrameWrite(f.rf,raw)
        extra=owner(f.rl,"control_write",f.w.add(1,"control_write",f.w.rg,value=777))
        with self.assertRaises(m._Failure):writer.write(f.rc,extra)
        self.assertFalse(f.rf.written)
        f=Fixture();raw=f.r.grant();m._FrameWrite(f.rf,raw).write(f.rc,f.r_write)
        before=len(f.w.calls)
        # A syntactically valid raw frame, even one the R actually wrote, is
        # not accepted without a bound single-use read receipt at G.
        with self.assertRaisesRegex(m._Failure,"frame_owner_unverified"):f.g.accept_grant(raw)
        self.assertEqual(len(f.w.calls),before)
        f=Fixture();raw=f.r.grant();m._FrameWrite(f.rf,raw).write(f.rc,f.r_write)
        reader=m._Reader("frame",f.gc,f.g_read)
        reader.poll(f.gc,f.g_read);received=reader.frame();f.g.accept_grant(received)
        self.assertTrue(reader.consumed)
        before=len(f.w.calls)
        with self.assertRaises(m._Failure):f.g.accept_grant(received)
        self.assertEqual(len(f.w.calls),before)

    def test_full_grant_may_arrive_despite_unverified_sender_return(self):
        for mode in ("interrupt","false","short"):
            f=Fixture();raw=f.r.grant();native=f.r_api.WriteFile
            def delivered(h,buf,n,count,overlapped):
                native(h,buf,n,count,overlapped)
                if mode=="interrupt":raise OSError("private")
                if mode=="false":return 0
                out(count,n-1);return 1
            f.r_api.WriteFile=delivered
            writer=m._FrameWrite(f.rf,raw)
            with self.assertRaises(m._Failure):writer.write(f.rc,f.r_write)
            self.assertTrue(f.r.failed)
            self.assertTrue(f.r.remote_admission_possible)
            self.assertTrue(f.r.grant_delivery_uncertain)
            self.assertFalse(f.rf.written)
            self.assertIs(f.r.writer,writer)
            self.assertIsNotNone(writer.pending_buffer)
            self.assertIsNotNone(f.r.query.value)
            self.assertIsNotNone(f.r.guardian.value)
            self.assertIsNotNone(f.rl.foreign_assignment)
            # Independently timely valid recipient bytes do not establish a
            # successful send at R. Even this fixed child may have been admitted.
            reader=m._Reader("frame",f.gc,f.g_read);reader.poll(f.gc,f.g_read)
            delivered_frame=reader.frame()
            f.g.accept_grant(delivered_frame)
            offer=f.g.create_offer()
            self.assertEqual(f.w.job["total"],1)
            self.assertEqual(f.w.job["active"],1)
            self.assertIsNotNone(f.g.client.process.value)
            before=len(f.w.calls)
            with self.assertRaises(m._Failure):f.g.accept_grant(delivered_frame)
            with self.assertRaises(m._Failure):f.g.create_offer()
            with self.assertRaises(m._Failure):f.r.accept_offer(offer)
            self.assertEqual(len(f.w.calls),before)
            self.assertFalse(f.rc.ticket_closed)
            self.assertNotIn((1,"CloseHandle",(f.r.query.value,)),f.w.calls)

    def test_wait_requested_timeout_uses_final_sample_no_stale_budget(self):
        for remaining,wanted in ((1500,1),(1000,0)):
            f=Fixture();f.through_capture()
            f.g.accept_finish(f.deliver(1,f.r.settle(f.deliver(2,f.g.seal()))))
            f.w.guardian["done"]=True
            original_handle=f.guardian.value
            ticks=iter((ARM+9*FREQ, ARM+10*FREQ-remaining,ARM+10*FREQ-remaining+1))
            def qpc(p):out(p,next(ticks,f.rc.last+1));return 1
            f.r_api.QueryPerformanceCounter=qpc
            f.rc.sample() # prior preparatory sample is deliberately stale
            self.assertIsNone(f.r.finish_guardian())
            waits=[args for r,n,args in f.w.calls if r==1 and n=="WaitForSingleObject"]
            self.assertEqual(waits[-1],(original_handle,wanted))
        f=Fixture()
        f.r_api.QueryPerformanceCounter=lambda p:(out(p,f.rc.last-1) or 1)
        before=sum(n=="WaitForSingleObject" for _,n,_ in f.w.calls)
        with self.assertRaises(m._Failure):f.r.grant()
        self.assertEqual(sum(n=="WaitForSingleObject" for _,n,_ in f.w.calls),before)

    def test_overlong_fixed_command_rejected_before_child_resource_creation(self):
        f=Fixture(image_path="C:\\"+"a"*32680+"\\python.exe");f.through_grant()
        # A path alone may be below the lexical cap, but appending the fixed
        # child argv makes the complete UTF16 command exceed 32767 units.
        with self.assertRaisesRegex(m._Failure,"command_unverified"):f.g.create_offer()
        self.assertTrue(f.g.failed)
        self.assertNotIn((2,"CreateFileW"),[(r,n) for r,n,_ in f.w.calls])

    def test_guardian_ticket_closes_only_on_confirmed_timely_seal_write_later_finish(self):
        f=Fixture();f.through_capture()
        seal=f.g.seal()
        self.assertFalse(f.gc.ticket_closed)
        observed=f.deliver(2,seal)
        self.assertTrue(f.gc.ticket_closed)
        finish=f.r.settle(observed)
        self.assertTrue(f.rc.ticket_closed)
        f.w.tick=f.gc.grant+2*FREQ+100_000 # FINISH now after original ticket, within overall
        self.assertLess(f.w.tick,ARM+10*FREQ)
        f.g.accept_finish(f.deliver(1,finish))
        self.assertEqual(f.g.phase,"finish_received")
        f.w.guardian["done"]=True
        self.assertIsNone(f.r.finish_guardian())
        for mode in ("FALSE","interrupt"):
            f=Fixture();f.through_capture()
            seal=f.g.seal()
            self.assertFalse(f.gc.ticket_closed)
            original=f.g_api.WriteFile
            def unproven(*args):
                original(*args) # complete bytes may already have reached R
                if mode=="interrupt":raise OSError("private")
                return 0
            f.g_api.WriteFile=unproven
            writer=m._FrameWrite(f.gf,seal)
            with self.assertRaises(m._Failure):writer.write(f.gc,f.g_write)
            self.assertFalse(f.gc.ticket_closed)
            self.assertFalse(f.gf.written)
            self.assertTrue(f.g.failed)
            self.assertIsNotNone(writer.pending_buffer)
            self.assertEqual(f.w.job["total"],1)
            self.assertEqual(f.w.job["active"],0)
            # The sender's failed publication cannot claim completed handoff.
            self.assertNotEqual(f.g.phase,"finish_received")

    def test_changed_or_erased_local_owner_is_not_a_closed_historical_handle(self):
        for changes in ({"value":None},{"value":777},{"kind":"job_assign"}):
            f=Fixture();hold=f.r_read
            for key,value in changes.items():setattr(hold,key,value)
            before=len(f.w.calls)
            with self.assertRaises(m._Failure):f.r.grant()
            self.assertEqual(len(f.w.calls),before)
            self.assertFalse(hold.closed)
        f=Fixture();hold=f.r_read;hold.value=777
        before=len(f.w.calls)
        with self.assertRaises(m._Failure):f.rl.close_known(f.r_api,(hold,))
        self.assertEqual(len(f.w.calls),before)
        self.assertFalse(hold.closed)

    def test_original_verified_lease_object_and_path_cannot_be_substituted(self):
        for path in (r"D:\Other\python.exe",r"C:\Other\python.exe",EXE):
            f=Fixture();f.through_grant()
            original=f.g.image
            replacement=replace(original,path=path)
            self.assertIsNot(replacement,original)
            self.assertIs(replacement.executable,original.executable)
            f.g.image=replacement
            before=len(f.w.calls)
            with self.assertRaises(m._Failure):f.g.create_offer()
            self.assertEqual(len(f.w.calls),before)
            self.assertTrue(f.g.failed)
            self.assertIs(f.g._bound_image[0],original)
            self.assertNotIn((2,"CreateProcessW"),[(r,n) for r,n,_ in f.w.calls])

    def test_premature_ticket_close_never_allows_ticket_frame_write(self):
        for delta in (1,1000,50000):
            f=Fixture();grant=f.r.grant()
            f.rc.ticket_closed=True;f.w.tick=f.rc.grant+2*FREQ+delta
            before=len(f.w.calls)
            with self.assertRaises(m._Failure):m._FrameWrite(f.rf,grant).write(f.rc,f.r_write)
            self.assertEqual(len(f.w.calls),before)
            self.assertFalse(f.rf.written)
            f=Fixture();f.through_capture();seal=f.g.seal()
            f.gc.ticket_closed=True;f.w.tick=f.gc.grant+2*FREQ+delta
            before=len(f.w.calls)
            with self.assertRaises(m._Failure):m._FrameWrite(f.gf,seal).write(f.gc,f.g_write)
            self.assertEqual(len(f.w.calls),before)
            self.assertFalse(f.gf.written)
        f=Fixture();f.through_grant();offer=f.g.create_offer();f.gc.ticket_closed=True
        with self.assertRaises(m._Failure):m._FrameWrite(f.gf,offer)
        f=Fixture();f.through_grant();ack=f.r.accept_offer(f.deliver(2,f.g.create_offer()))
        f.rc.ticket_closed=True
        with self.assertRaises(m._Failure):m._FrameWrite(f.rf,ack)
        f=Fixture();f.rc.ticket_closed=True
        before=len(f.w.calls)
        with self.assertRaises(m._Failure):f.r.grant()
        self.assertEqual(len(f.w.calls),before)

    def test_entire_mixed_close_group_prevalidated_before_first_witness(self):
        for kind in ("foreign","mutated","unwaited","duplicate"):
            f=Fixture();f.through_ack()
            first=f.r.query; value=first.value
            if kind=="foreign":
                later=m._Owned(777,"guardian_process")
            elif kind=="mutated":
                later=f.guardian;later.value=777
            elif kind=="unwaited":
                later=f.r.child
            else:
                later=first
            before=len(f.w.calls)
            with self.assertRaises(m._Failure):f.rc.close_many((first,later))
            self.assertEqual(len(f.w.calls),before)
            self.assertEqual(first.value,value)
            self.assertFalse(first.closed)
        # Even an actually finished fixture child does not authorize a
        # direct wait/exit or release before consuming the exact SEALED frame.
        f=Fixture();f.through_capture()
        before=len(f.w.calls)
        with self.assertRaises(m._Failure):f.rc.wait(f.r.child,"child_observation")
        with self.assertRaises(m._Failure):f.rc.exit_code(f.r.child,"child_observation")
        with self.assertRaises(m._Failure):f.rc.close_many((f.r.child,))
        self.assertEqual(len(f.w.calls),before)
        self.assertFalse(f.r.child.closed)
        self.assertFalse(f.rc.signalled or f.rc.exit_codes)
        # Mutate the later owner just after the final otherwise-correct
        # independent account response; no earlier query witness is closed.
        f=Fixture();f.through_capture()
        f.g.accept_finish(f.deliver(1,f.r.settle(f.deliver(2,f.g.seal()))))
        f.w.guardian["done"]=True
        original=f.r_api.QueryInformationJobObject
        def mutate(*args):
            result=original(*args)
            f.guardian.value=777
            return result
        f.r_api.QueryInformationJobObject=mutate
        first=f.r.query;value=first.value
        with self.assertRaises(m._Failure):f.r.finish_guardian()
        self.assertEqual(first.value,value)
        self.assertFalse(first.closed)
        self.assertTrue(f.r.failed)
        self.assertNotIn((1,"CloseHandle",(value,)),f.w.calls)

    def test_private_resource_helpers_require_exact_live_role_action(self):
        # A genuine accepted GRANT is necessary but is not itself an exposed
        # helper-call permission. Only the fixed role transition may create.
        for mode in ("alternate","clone","direct","missing_role","failed_role","failed_frames","wrong_clock"):
            f=Fixture();f.through_grant()
            clock,lease=f.gc,f.image
            if mode=="alternate":lease=replace(lease,path=r"D:\Other\python.exe")
            if mode=="clone":lease=replace(lease)
            if mode=="missing_role":clock.handoff=None
            if mode=="failed_role":f.g.failed=True
            if mode=="failed_frames":f.gf.failed=True
            if mode=="wrong_clock":
                other=Fixture();clock=other.gc
            before=len(f.w.calls)
            other_before=len(other.w.calls) if mode=="wrong_clock" else None
            with self.assertRaises(m._Failure):
                m._client_create(clock,lease,f.g.assignment,f.g.deferred)
            self.assertEqual(len(f.w.calls),before)
            if other_before is not None:self.assertEqual(len(other.w.calls),other_before)
            self.assertFalse(f.gl.create_attempted)
            self.assertEqual(f.w.job["total"],0)
        # Standalone manually granted QPC and a genuine exact ledger shape
        # cannot establish the required consumed private GRANT receipt.
        f=Fixture()
        f.gc.grant_at(f.gc.last)
        assignment=owner(f.gl,"job_assign",f.w.add(2,"assignment",f.w.job,value=777))
        f.gc.handoff=None
        before=len(f.w.calls)
        with self.assertRaises(m._Failure):
            m._client_create(f.gc,f.image,assignment,f.g.deferred)
        self.assertEqual(len(f.w.calls),before)
        self.assertFalse(f.gl.create_attempted)

        for mode in ("ready","failed_role","failed_frames","direct_body","fake_context"):
            f=Fixture()
            if mode=="failed_role":f.r.failed=True
            if mode=="failed_frames":f.rf.failed=True
            if mode=="fake_context":f.r._active=m._Action(f.r,"_grant","ready","grant")
            before=len(f.w.calls)
            with self.assertRaises(m._Failure):
                if mode=="direct_body":f.r._grant()
                else:m._job_setup(f.rc,f.guardian)
            self.assertEqual(len(f.w.calls),before)
            self.assertFalse(f.rl.job_setup_attempted)

    def test_private_duplicate_attribute_pipe_helpers_do_not_create_or_delete_early(self):
        f=Fixture();f.through_grant()
        raw=f.g.create_offer()
        offered=m._Offer(f.rc.binding,f.g.client.process.value)
        before=len(f.w.calls)
        with self.assertRaises(m._Failure):
            m._duplicate_local(f.rc,f.guardian,offered)
        self.assertEqual(len(f.w.calls),before)
        self.assertIsNone(f.r.child)
        self.assertTrue(f.gl.attributes.initialized)
        before=len(f.w.calls)
        with self.assertRaises(m._Failure):f.gl.attributes.delete(f.gc)
        self.assertEqual(len(f.w.calls),before)
        self.assertTrue(f.gl.attributes.initialized)
        self.assertFalse(f.gl.attributes.delete_pending)
        # Exact bytes read, but not yet consumed by the real role transition.
        offer=f.deliver(2,raw)
        before=len(f.w.calls)
        with self.assertRaises(m._Failure):m._duplicate_local(f.rc,f.guardian,offered)
        with self.assertRaises(m._Failure):f.r.receive_owned(offer)
        self.assertEqual(len(f.w.calls),before)
        self.assertFalse(f.r.control_reader.consumed)
        ack=f.deliver(1,f.r.accept_offer(offer))
        before=len(f.w.calls)
        with self.assertRaises(m._Failure):f.gl.attributes.delete(f.gc)
        self.assertEqual(len(f.w.calls),before)
        self.assertTrue(f.gl.attributes.initialized)
        f.g.accept_ack(ack)
        self.assertFalse(f.gl.attributes.initialized)
        f=Fixture();f.through_grant()
        before=len(f.w.calls)
        with self.assertRaises(m._Failure):m._pipe(f.gc,"stdout")
        with self.assertRaises(m._Failure):m._attributes(f.gc,f.g.assignment.value,(1,2,3))
        with self.assertRaises(m._Failure):f.g._create_offer()
        self.assertEqual(len(f.w.calls),before)
        self.assertFalse(f.gl.create_attempted)

    def test_original_role_context_and_late_create_boundaries(self):
        for name in ("clock","frames","api","ledger","binding","grant_receipt"):
            f=Fixture();f.through_grant();other=Fixture()
            if name=="clock":f.g.clock=other.gc
            if name=="frames":f.g.frames=other.gf
            if name=="api":f.gc.api=other.g_api
            if name=="ledger":f.gc.ledger=other.gl
            if name=="binding":f.gc.binding=replace(f.gc.binding)
            if name=="grant_receipt":f.g._received=None
            before=len(f.w.calls);others=len(other.w.calls)
            with self.assertRaises(m._Failure):f.g.create_offer()
            self.assertEqual(len(f.w.calls),before)
            self.assertEqual(len(other.w.calls),others)
            self.assertTrue(f.g.failed)
            self.assertFalse(f.gl.create_attempted)
        for mode in ("lease","grant","both_grants","ticket","assignment","context","attributes"):
            f=Fixture();f.through_grant();original=f.g_api.GetSystemWindowsDirectoryW
            def mutate(*args):
                n=original(*args)
                if mode=="lease":f.g.image=replace(f.image,path=r"D:\Other\python.exe")
                if mode=="grant":f.gc.grant+=1
                if mode=="both_grants":f.gc.grant+=1;f.gf.grant+=1
                if mode=="ticket":f.gc.ticket_closed=True
                if mode=="assignment":f.g.assignment.value=777
                if mode=="context":f.gl.inflight=None
                if mode=="attributes":f.gl.attributes.jobs[0]=777
                return n
            f.g_api.GetSystemWindowsDirectoryW=mutate
            with self.assertRaises(m._Failure):f.g.create_offer()
            self.assertNotIn((2,"CreateProcessW"),[(r,n) for r,n,_ in f.w.calls])
            self.assertEqual(f.w.job["total"],0)
            self.assertTrue(f.gl.create_attempted)
            self.assertTrue(f.gl.attributes.initialized)
            self.assertEqual(len(f.g.prepared),5)
        # Drop the in-flight guard on a returned native call: positive owned
        # handles must still be retained before the later failed role check.
        f=Fixture();f.through_grant();original=f.g_api.CreateProcessW
        def lose_context(*args):
            result=original(*args);f.gl.inflight=None;return result
        f.g_api.CreateProcessW=lose_context
        with self.assertRaises(m._Failure):f.g.create_offer()
        self.assertEqual(f.w.job["total"],1)
        self.assertEqual(sum(o.kind in ("child_process","child_thread") for o in f.gl.owners),2)
        self.assertEqual(f.w.calls[-1][:2],(2,"CreateProcessW"))
        self.assertIsNotNone(f.g.client)
        self.assertTrue(f.gl.attributes.initialized)
        self.assertIsNotNone(f.gl.launch_buffers)
        self.assertTrue(f.g.failed)
        self.assertIsNone(f.gl.pending)
        self.assertIsNone(f.g._active)
        self.assertIsNone(f.gc.inflight)
        before=len(f.w.calls)
        with self.assertRaises(m._Failure):f.g.create_offer()
        self.assertEqual(len(f.w.calls),before)

    def test_reentered_transition_never_starts_a_second_native_role_action(self):
        f=Fixture();f.through_grant();original=f.g_api.CreateFileW
        def reenter(*args):
            before=len(f.w.calls)
            with self.assertRaises(m._Failure):f.g.create_offer()
            self.assertEqual(len(f.w.calls),before)
            return original(*args)
        f.g_api.CreateFileW=reenter
        with self.assertRaises(m._Failure):f.g.create_offer()
        self.assertTrue(f.g.failed)
        self.assertTrue(any(o.kind=="stdin" and o.value is not None for o in f.gl.owners))
        self.assertNotIn((2,"CreatePipe"),[(r,n) for r,n,_ in f.w.calls])
        self.assertNotIn((2,"CreateProcessW"),[(r,n) for r,n,_ in f.w.calls])
        self.assertIsNone(f.g._active)
        self.assertIsNone(f.gc.inflight)
        self.assertIsNone(f.gl.inflight)

    @staticmethod
    def _native_trace():
        """Actual fixed fake role route; identify each in-flight API boundary."""
        f=Fixture();trace=[]
        for api,clock in ((f.r_api,f.rc),(f.g_api,f.gc)):
            original=api.event
            def track(name,*args,api=api,clock=clock,original=original):
                trace.append((api.role,name,clock.inflight is not None))
                return original(name,*args)
            api.event=track
        assert f.finish() is None
        return trace

    def _assert_lost_boundary_stops(self,role,name,ordinal,mode):
        f=Fixture();other=Fixture()
        api,clock,handoff,ledger=(f.r_api,f.rc,f.r,f.rl) if role==1 else (f.g_api,f.gc,f.g,f.gl)
        foreign_api,foreign_ledger=(other.r_api,other.rl) if role==1 else (other.g_api,other.gl)
        original=getattr(api,name)
        count=0;stopped=[]
        def mutate(*args):
            nonlocal count
            result=original(*args)
            count+=1
            if count==ordinal:
                if mode=="api":
                    clock.api=foreign_api
                elif mode=="api_ledger":
                    clock.api,clock.ledger=foreign_api,foreign_ledger
                elif mode=="all_context":
                    self.assertIsNotNone(clock.inflight)
                    handoff._active=clock.inflight=ledger.inflight=None
                elif mode=="handoff":
                    clock.handoff=None
                stopped.append(len(f.w.calls))
            return result
        setattr(api,name,mutate)
        foreign_before=len(other.w.calls)
        with self.assertRaises(m._Failure):f.finish()
        self.assertEqual(len(stopped),1,(role,name,ordinal,mode))
        self.assertEqual(len(f.w.calls),stopped[0],(role,name,ordinal,mode))
        self.assertEqual(len(other.w.calls),foreign_before,(role,name,ordinal,mode))
        self.assertTrue(handoff.failed)
        self.assertNotEqual(f.r.phase,"handoff_complete")

    def test_every_fixed_route_qpc_site_rejects_lost_original_or_entry_action(self):
        ordinals={};cases=0
        for role,name,active in self._native_trace():
            if name!="QueryPerformanceCounter":continue
            ordinals[role]=ordinal=ordinals.get(role,0)+1
            for mode in ("api_ledger","all_context") if active else ("api_ledger","handoff"):
                with self.subTest(role=role,ordinal=ordinal,mode=mode):
                    self._assert_lost_boundary_stops(role,name,ordinal,mode)
                cases+=1
        self.assertGreater(cases,100)

    def test_native_read_probe_and_transport_returns_reject_context_loss_before_next_call(self):
        names={"GetCurrentProcess","GetHandleInformation","QueryInformationJobObject",
               "IsProcessInJob","GetSystemWindowsDirectoryW","WaitForSingleObject",
               "GetExitCodeProcess","InitializeProcThreadAttributeList",
               "PeekNamedPipe","ReadFile","WriteFile","last_error"}
        ordinals={};cases=0
        for role,name,active in self._native_trace():
            if name not in names:continue
            key=(role,name);ordinals[key]=ordinal=ordinals.get(key,0)+1
            for mode in ("api","all_context") if active else ("api","handoff"):
                with self.subTest(role=role,name=name,ordinal=ordinal,mode=mode):
                    self._assert_lost_boundary_stops(role,name,ordinal,mode)
                cases+=1
        self.assertGreater(cases,50)

    def test_capture_requires_actual_role_action_and_last_error_preserves_original_context(self):
        f=Fixture();f.through_ack()
        f.w.pipes[0]["data"].extend(b"unread")
        before=len(f.w.calls)
        with self.assertRaises(m._Failure):f.g.stdout.poll(f.gc,f.g.client.stdout_read)
        self.assertEqual(len(f.w.calls),before)
        self.assertEqual(bytes(f.w.pipes[0]["data"]),b"unread")
        self.assertEqual(bytes(f.g.stdout.data),b"")
        # A genuine frame EOF may need last_error, but not from a replaced
        # API/actor, and not even on the original API after context loss.
        f=Fixture();other=Fixture();f.w.rg["eof"]=True
        reader=m._Reader("frame",f.gc,f.g_read)
        original=f.g_api.PeekNamedPipe
        def swap(*args):
            result=original(*args);self.assertEqual(result,0)
            f.gc.api=other.g_api
            return result
        f.g_api.PeekNamedPipe=swap
        before=len(other.w.calls)
        with self.assertRaises(m._Failure):reader.poll(f.gc,f.g_read)
        self.assertEqual(f.w.calls[-1][:2],(2,"PeekNamedPipe"))
        self.assertEqual(len(other.w.calls),before)
        self.assertFalse(reader.eof)
        self.assertIsNotNone(reader.pending_buffer)
        # Full grant bytes delivered before context loss remain possible
        # remote admission, never positively verified publication.
        f=Fixture();other=Fixture();raw=f.r.grant();writer=m._FrameWrite(f.rf,raw)
        original=f.r_api.WriteFile
        def delivered(*args):
            result=original(*args);f.rc.api=other.r_api;return result
        f.r_api.WriteFile=delivered
        before=len(other.w.calls)
        with self.assertRaises(m._Failure):writer.write(f.rc,f.r_write)
        self.assertEqual(f.w.calls[-1][:2],(1,"WriteFile"))
        self.assertEqual(len(other.w.calls),before)
        self.assertEqual(bytes(f.w.rg["data"]),raw)
        self.assertTrue(f.r.remote_admission_possible and f.r.grant_delivery_uncertain)
        self.assertFalse(f.rf.written)
        self.assertIsNotNone(writer.pending_buffer)

    def test_typed_wait_and_exit_require_intended_action_owner_and_receipt(self):
        f=Fixture()
        before=len(f.w.calls)
        with self.assertRaises(m._Failure):f.rc.wait(f.guardian,"guardian_process",initial=True)
        self.assertEqual(len(f.w.calls),before)
        f.through_capture()
        for clock,owner,kind in ((f.rc,f.r.child,"child_observation"),(f.gc,f.g.client.process,"child_process")):
            before=len(f.w.calls)
            with self.assertRaises(m._Failure):clock.wait(owner,kind)
            with self.assertRaises(m._Failure):clock.exit_code(owner,kind)
            self.assertEqual(len(f.w.calls),before)
            self.assertFalse(clock.signalled or clock.exit_codes)
        # Remove a still-owned signalled witness in the last QPC before
        # GetExitCodeProcess. Neither old numeric slot nor another handle may
        # receive code credit, and no new call occurs after the loss.
        f=Fixture();f.through_capture()
        seal=f.deliver(2,f.g.seal())
        original=f.r_api.QueryPerformanceCounter
        before_count=[]
        def lose_before_exit(p):
            result=original(p)
            if f.rc.signalled and not before_count:
                f.rl.owners.remove(f.r.child)
                before_count.append(len(f.w.calls))
            return result
        f.r_api.QueryPerformanceCounter=lose_before_exit
        with self.assertRaises(m._Failure):f.r.settle(seal)
        self.assertEqual(len(before_count),1)
        self.assertEqual(len(f.w.calls),before_count[0])
        self.assertFalse(f.rc.exit_codes)
        self.assertFalse(f.r.child.closed)
        self.assertFalse(f.rc.ticket_closed)

    def test_closed_read_slots_reject_callable_neutral_and_reentrant_invocations(self):
        f=Fixture();other=Fixture()
        before,foreign_before=len(f.w.calls),len(other.w.calls)
        for op,args in ((f.rc.call,(other.r_api.WaitForSingleObject,f.guardian.value,0)),
                        (f.rc.call,(f.r_api.GetCurrentProcess,)),
                        (f.rc.error_call,(other.r_api.WaitForSingleObject,f.guardian.value,0)),
                        (f.rc.call,("setup_current",)),(f.rc.call,("flags:guardian_process",f.guardian)),
                        (f.gc.error_call,("attribute_probe",)),(f.gc.call,("windows_root",))):
            with self.assertRaises(m._Failure):op(*args)
        self.assertEqual(len(f.w.calls),before)
        self.assertEqual(len(other.w.calls),foreign_before)
        for mode in ("foreign_callable","own_callable","named","error_callable"):
            f=Fixture();other=Fixture()
            original=f.r_api.CreateJobObjectW
            def reenter(*args):
                before,foreign_before=len(f.w.calls),len(other.w.calls)
                with self.assertRaises(m._Failure):
                    if mode=="foreign_callable":
                        f.rc.call(other.r_api.WaitForSingleObject,f.guardian.value,0)
                    elif mode=="own_callable":
                        f.rc.call(f.r_api.GetCurrentProcess)
                    elif mode=="named":
                        f.rc.call("setup_current")
                    else:
                        f.rc.error_call(other.r_api.WaitForSingleObject,f.guardian.value,0)
                self.assertEqual(len(f.w.calls),before)
                self.assertEqual(len(other.w.calls),foreign_before)
                return original(*args)
            f.r_api.CreateJobObjectW=reenter
            with self.assertRaises(m._Failure):f.r.grant()
            self.assertTrue(f.r.failed)
            self.assertIsNotNone(f.r.setup)
            self.assertIn(f.r.setup,f.rl.owners)
            self.assertEqual(f.w.calls[-1][:2],(1,"CreateJobObjectW"))
            self.assertFalse(f.rl.native_active)
        # Actual fixed route still invokes all six intended read/probe
        # exports in their own roles, once per exact slot.
        self.assertIsNone(Fixture().finish())

    def test_nonacquisition_extra_custody_stops_before_next_observation(self):
        for role,name in ((1,"SetInformationJobObject"),(2,"SetHandleInformation"),
                          (2,"UpdateProcThreadAttribute"),(2,"DeleteProcThreadAttributeList"),
                          (1,"CloseHandle")):
            f=Fixture()
            api,ledger=(f.r_api,f.rl) if role==1 else (f.g_api,f.gl)
            original=getattr(api,name)
            retained=[];stopped=[]
            def mutate(*args):
                result=original(*args)
                h=f.w.add(role,"extra",{},value=777)
                extra=m._Owned(h,"extra")
                ledger.owners.append(extra)
                retained.append(extra);stopped.append(len(f.w.calls))
                return result
            setattr(api,name,mutate)
            with self.assertRaises(m._Failure):f.finish()
            self.assertEqual(len(stopped),1,(role,name))
            self.assertEqual(len(f.w.calls),stopped[0],(role,name))
            self.assertIn(retained[0],ledger.owners)
            self.assertEqual(retained[0].value,777)
            self.assertFalse(ledger.native_active)
            if name=="DeleteProcThreadAttributeList":
                self.assertFalse(f.gl.attributes.initialized) # positive void delete retained
            if name=="CloseHandle":
                self.assertTrue(f.r.setup.closed) # positive known close retained

    def test_positive_acquisition_extra_custody_denies_after_preserving_returned_handles(self):
        f=Fixture();f.through_grant()
        original=f.g_api.CreateProcessW
        extra=m._Owned(f.w.add(2,"extra",{},value=777),"extra")
        def mutate(*args):
            result=original(*args)
            f.gl.owners.append(extra)
            return result
        f.g_api.CreateProcessW=mutate
        with self.assertRaises(m._Failure):f.g.create_offer()
        self.assertEqual(f.w.calls[-1][:2],(2,"CreateProcessW"))
        self.assertEqual(f.w.job["total"],1)
        self.assertIsNotNone(f.g.client)
        self.assertIn(f.g.client.process,f.gl.owners)
        self.assertIn(f.g.client.thread,f.gl.owners)
        self.assertIn(extra,f.gl.owners)
        self.assertIsNotNone(f.gl.launch_buffers)
        self.assertTrue(f.gl.attributes.initialized)
        self.assertIsNone(f.gl.pending)
        self.assertFalse(f.gl.native_active)

    def test_read_slot_claim_loss_before_or_after_call_is_not_authority(self):
        for when in ("pre_qpc","post_read"):
            f=Fixture()
            name="QueryPerformanceCounter" if when=="pre_qpc" else "GetHandleInformation"
            original=getattr(f.r_api,name)
            stopped=[]
            def remove_claim(*args):
                result=original(*args)
                if "read:flags:job_setup" in f.r._claimed and not stopped:
                    f.r._claimed.remove("read:flags:job_setup")
                    stopped.append(len(f.w.calls))
                return result
            setattr(f.r_api,name,remove_claim)
            with self.assertRaises(m._Failure):f.r.grant()
            self.assertEqual(len(stopped),1)
            self.assertEqual(len(f.w.calls),stopped[0])
            self.assertIsNotNone(f.r.setup)
            self.assertTrue(f.r.failed)
            self.assertEqual(f.w.calls[-1][:2],(1,name))

    def test_positive_raw_return_retained_when_prior_owner_corrupted(self):
        for mode in ("job","stdin","pi","foreign"):
            f=Fixture()
            if mode in ("stdin","pi"):f.through_grant()
            api,ledger=(f.r_api,f.rl) if mode in ("job","foreign") else (f.g_api,f.gl)
            prior=f.guardian if mode in ("job","foreign") else f.g.assignment
            before_value=prior.value
            method={"job":"CreateJobObjectW","stdin":"CreateFileW","pi":"CreateProcessW",
                    "foreign":"DuplicateHandle"}[mode]
            original=getattr(api,method)
            observed=[];stopped=[]
            def mutate(*args):
                result=original(*args)
                if mode=="foreign" and args[4]!=m.JOB_ASSIGN:
                    return result
                if mode=="pi":
                    observed.extend((("child_process",args[-1]._obj.hProcess),
                                     ("child_thread",args[-1]._obj.hThread)))
                elif mode=="foreign":
                    observed.append(("foreign_assignment",args[3]._obj.value))
                else:
                    observed.append(("job_setup" if mode=="job" else "stdin",result))
                prior.value=7777
                stopped.append(len(f.w.calls))
                return result
            setattr(api,method,mutate)
            with self.assertRaises(m._Failure):
                if mode in ("job","foreign"):f.r.grant()
                else:f.g.create_offer()
            self.assertEqual(len(stopped),1,mode)
            self.assertEqual(len(f.w.calls),stopped[0],mode)
            self.assertEqual(ledger.pending_returns,tuple(observed),mode)
            self.assertTrue(any(state[0] is prior and state[2]==before_value
                                for state in ledger.pending_origin[1]),mode)
            self.assertTrue(ledger.unavailable,mode)
            if mode=="foreign":
                self.assertIsNone(ledger.foreign_assignment)
            else:
                self.assertFalse(any(o.value==raw for _,raw in observed for o in ledger.owners),mode)
            if mode=="pi":
                self.assertEqual(ledger.process_info.hProcess,observed[0][1])
                self.assertEqual(ledger.process_info.hThread,observed[1][1])
                self.assertIsNotNone(ledger.launch_buffers)
            before=len(f.w.calls)
            with self.assertRaises(m._Failure):ledger.close_known(api,(prior,))
            self.assertEqual(len(f.w.calls),before)
            self.assertEqual(ledger.pending_returns,tuple(observed))

    def test_raw_alias_is_not_owned_and_pending_evidence_cannot_be_replaced(self):
        ledger=m._Ledger()
        original=owner(ledger,"retained",101)
        ledger.begin("pair")
        with self.assertRaises(m._Failure):
            ledger.adopt_group((("first",101),("second",202)))
        self.assertEqual(ledger.pending_returns,(("first",101),("second",202)))
        self.assertEqual(ledger.owners,[original])
        self.assertTrue(ledger.unavailable)
        with self.assertRaises(m._Failure):ledger.adopt(303)
        self.assertEqual(ledger.pending_returns,(("first",101),("second",202)))
        ledger=m._Ledger()
        ledger.begin("pair")
        with self.assertRaises(m._Failure):ledger.adopt_group((("first",101),("second",101)))
        self.assertEqual(ledger.pending_returns,(("first",101),("second",101)))
        self.assertEqual(ledger.owners,[])
        self.assertTrue(ledger.unavailable)

    def test_runtime_role_substitution_equal_numeric_value_is_not_exact_role(self):
        class OtherInt(int):
            pass
        for role in (m._R,m._G):
            for ref in ("clock","frames"):
                for replacement in (float(role),OtherInt(role))+( (True,) if role==m._R else () ):
                    f=Fixture()
                    clock,frames,handoff=(f.rc,f.rf,f.r) if role==m._R else (f.gc,f.gf,f.g)
                    if role==m._G:f.through_grant()
                    setattr(clock if ref=="clock" else frames,"role",replacement)
                    before=len(f.w.calls)
                    with self.assertRaises(m._Failure):
                        if role==m._R:handoff.grant()
                        else:handoff.create_offer()
                    self.assertEqual(len(f.w.calls),before)
                    self.assertTrue(handoff.failed)
