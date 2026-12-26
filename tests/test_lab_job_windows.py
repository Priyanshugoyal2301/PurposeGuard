"""PG-VM-0021C source-preparation tests: inert fake exports, no native API."""
import ctypes as c
import hashlib
import io
import json
import types
import unittest
from unittest.mock import patch

from purposeguard import lab_job_windows as m

EXE = r"C:\Trusted Python\python.exe"
DLL = r"C:\Trusted Python\python311.dll"
EXE_BYTES = b"fictional executable bytes"
DLL_BYTES = b"fictional dll bytes"
PIN = m._Pin(hashlib.sha256(EXE_BYTES).hexdigest(), len(EXE_BYTES),
             hashlib.sha256(DLL_BYTES).hexdigest(), len(DLL_BYTES))


def out(pointer, value):
    pointer._obj.value = value


class Fake:
    """Only fixed synthetic local handles; no actual host/file operations."""
    def __init__(self):
        self.calls = []
        self.fault = {}
        self.arch = (0,0x8664)
        self.current = 0xffffffffffffffff
        self.drive = 3
        self.elevation = 0
        self.in_job = 0
        self.opened = {}
        self.closed = []
        self.files = {EXE:EXE_BYTES, DLL:DLL_BYTES}
        self.offsets = {}
        self.exe_path, self.dll_path = EXE, DLL
        self.info_flags = 0x80
        self.links = 1
        self.inherit = 0

    def _call(self, name, *args):
        self.calls.append((name, args))
        fault = self.fault.get(name)
        if isinstance(fault, BaseException):
            raise fault
        return fault

    def GetCurrentProcess(self):
        self._call("GetCurrentProcess")
        return self.current  # exact pseudo-handle, never closed

    def IsWow64Process2(self,current,process,native):
        f=self._call("IsWow64Process2",current)
        if f is not None:
            return f
        out(process,self.arch[0]);out(native,self.arch[1])
        return 1

    def OpenProcessToken(self, current, access, ptr):
        f = self._call("OpenProcessToken", current, access)
        if f is not None:
            return f
        out(ptr, 101)
        return 1

    def GetTokenInformation(self, token, kind, ptr, size, returned):
        f = self._call("GetTokenInformation", token, kind, size)
        if f is not None:
            return f
        ptr._obj.TokenIsElevated = self.elevation
        out(returned, size)
        return 1

    def IsProcessInJob(self, current, job, ptr):
        f = self._call("IsProcessInJob", current, job)
        if f is not None:
            return f
        out(ptr, self.in_job)
        return 1

    def GetModuleHandleW(self, name):
        f = self._call("GetModuleHandleW", name)
        return 102 if f is None else f

    def GetModuleFileNameW(self, module, buffer, cap):
        f = self._call("GetModuleFileNameW", module, cap)
        if f is not None:
            return f
        buffer.value = self.exe_path if module is None else self.dll_path
        return len(buffer.value)

    def GetDriveTypeW(self, root):
        f=self._call("GetDriveTypeW",root)
        return self.drive if f is None else f

    def CreateFileW(self, path, access, share, attrs, disposition, flags, template):
        f = self._call("CreateFileW", path, access, share, attrs, disposition, flags, template)
        if f is not None:
            return f
        handle = 201 if path == EXE else 202
        self.opened[handle] = path
        self.offsets[handle] = 0
        return handle

    def GetHandleInformation(self, handle, ptr):
        f = self._call("GetHandleInformation", handle)
        if f is not None:
            return f
        out(ptr, self.inherit)
        return 1

    def GetFinalPathNameByHandleW(self, handle, buffer, cap, flags):
        f = self._call("GetFinalPathNameByHandleW", handle, cap, flags)
        if f is not None:
            return f
        buffer.value = "\\\\?\\" + self.opened[handle]
        return len(buffer.value)

    def GetFileInformationByHandle(self, handle, ptr):
        f = self._call("GetFileInformationByHandle", handle)
        if f is not None:
            return f
        v = ptr._obj
        v.dwFileAttributes = self.info_flags
        v.nNumberOfLinks = self.links
        v.nFileSizeHigh = 0
        v.nFileSizeLow = len(self.files[self.opened[handle]])
        v.dwVolumeSerialNumber = 5
        v.nFileIndexHigh = 0
        v.nFileIndexLow = handle
        v.ftLastWriteTime.dwHighDateTime = 0
        v.ftLastWriteTime.dwLowDateTime = 12
        return 1

    def ReadFile(self, handle, buffer, request, count, overlapped):
        f = self._call("ReadFile", handle, request, overlapped)
        if f is not None:
            return f
        data = self.files[self.opened[handle]][self.offsets[handle]:self.offsets[handle]+request]
        c.memmove(buffer, data, len(data))
        self.offsets[handle] += len(data)
        out(count, len(data))
        return 1

    def CloseHandle(self, handle):
        f = self._call("CloseHandle", handle)
        if f is not None:
            return f
        self.closed.append(handle)
        return 1


def verify(fake, ledger, pin=PIN):
    with patch.object(m.sys, "executable", EXE):
        return m._verify_pin(fake, pin, ledger)


class NativeSourceTests(unittest.TestCase):
    def test_host_and_disabled_entry_never_load(self):
        self.assertIsNone(m._ACTIVATION_PIN)
        self.assertFalse(m._DRIVER_COMPLETE)
        with patch.object(c, "WinDLL", side_effect=AssertionError("DLL loader"), create=True), \
             patch("subprocess.Popen", side_effect=AssertionError("process launch")):
            for args, reason in (((), "activation_pin_absent"), (("--_guardian",), "activation_pin_absent"),
                                 (("--other",), "invalid_invocation"), (("x","y"), "invalid_invocation"),
                                 ([], "invalid_invocation"), ((object(),), "invalid_invocation")):
                with patch("sys.stdout", new_callable=io.StringIO) as stream:
                    self.assertIn(m.main(args), (1,2))
                    r = json.loads(stream.getvalue())
                self.assertEqual(r["reason"], reason)
                self.assertEqual(r["result"], "not_ready")
                for key in ("native_called","controller_invoked","vm_touched","source_authenticated",
                            "isolation_verified","shutdown_confirmed","launch_authorized",
                            "stop_authorized","qualification_ready"):
                    self.assertIs(r[key], False)
            with self.assertRaisesRegex(m._Failure, "activation_pin_absent"):
                m._load_native()
            with patch.object(m, "_ACTIVATION_PIN", PIN):
                self.assertEqual(m._gate(()), "driver_incomplete")
                with self.assertRaisesRegex(m._Failure, "driver_incomplete"):
                    m._load_native()
            with patch.object(m, "_ACTIVATION_PIN", PIN), patch.object(m, "_DRIVER_COMPLETE", True), \
                 patch.object(m, "_host_supported", return_value=False):
                self.assertEqual(m._gate(()), "unsupported_host")
                with self.assertRaisesRegex(m._Failure, "unsupported_host"):
                    m._load_native()

    def test_actual_pointer_abi_and_fixed_signature_allowlist(self):
        self.assertTrue(m._layout_ok())
        self.assertEqual(c.sizeof(m.H), 8)
        self.assertEqual(c.sizeof(m.DWORD), 4)
        self.assertEqual(c.sizeof(m.BOOL), 4)
        self.assertEqual(c.sizeof(m.STARTUPINFOEXW), 112)
        self.assertEqual(m.STARTUPINFOW.hStdInput.offset, 80)
        self.assertEqual(m.PROCESS_INFORMATION.hThread.offset, 8)
        self.assertEqual(m.BASIC_ACCOUNTING.TotalProcesses.offset, 36)
        self.assertEqual(m.FILE_INFORMATION.nFileIndexLow.offset, 48)
        expected = {"GetCurrentProcess","IsWow64Process2","GetModuleHandleW","GetModuleFileNameW",
                    "GetSystemWindowsDirectoryW","GetDriveTypeW","CreateFileW","GetFileInformationByHandle",
                    "GetFinalPathNameByHandleW","ReadFile","WriteFile","CloseHandle",
                    "GetHandleInformation","SetHandleInformation","CreatePipe","PeekNamedPipe",
                    "CreateJobObjectW","SetInformationJobObject","QueryInformationJobObject","DuplicateHandle",
                    "IsProcessInJob","InitializeProcThreadAttributeList","UpdateProcThreadAttribute",
                    "DeleteProcThreadAttributeList","CreateProcessW","WaitForSingleObject",
                    "GetExitCodeProcess","QueryPerformanceCounter","QueryPerformanceFrequency"}
        self.assertEqual({x[0] for x in m._KERNEL}, expected)
        self.assertEqual({x[0] for x in m._ADVAPI}, {"OpenProcessToken","GetTokenInformation"})
        def unused():
            raise AssertionError("no invocation")
        k = types.SimpleNamespace(**{name:lambda: unused() for name in expected})
        a = types.SimpleNamespace(OpenProcessToken=lambda: unused(), GetTokenInformation=lambda: unused())
        table = m._Bindings(k,a)
        self.assertIs(table.CreateProcessW.restype, m.BOOL)
        self.assertEqual(len(table.CreateProcessW.argtypes),10)
        self.assertEqual(table.CreateProcessW.argtypes[-1], c.POINTER(m.PROCESS_INFORMATION))
        self.assertEqual(table.DuplicateHandle.argtypes,(m.H,m.H,m.H,m.PH,m.DWORD,m.BOOL,m.DWORD))
        self.assertIsNone(table.DeleteProcThreadAttributeList.restype)
        with self.assertRaisesRegex(m._Failure,"native_binding_unverified"):
            m._Bindings(types.SimpleNamespace(), a)

    def test_exact_pinned_images_retained_and_fixed_command(self):
        f, l = Fake(), m._Ledger()
        lease = verify(f,l)
        self.assertEqual(lease.path,EXE)
        self.assertEqual([o.value for o in l.owners],[None,201,202])
        self.assertEqual(f.closed,[101])
        self.assertIsNone(l.pending)
        self.assertFalse(l.unavailable)
        self.assertIn('"'+EXE+'" -I -S -B -c "', m._child_command(lease))
        self.assertTrue(m._child_command(lease).endswith('sys.stdout.buffer.flush()"'))
        from purposeguard.lab_job_binding import CHILD_ARGS
        self.assertEqual(m._CHILD,CHILD_ARGS[4])
        with patch.object(m,"__file__",r"C:\Trusted Repo\purposeguard\lab_job_windows.py"):
            self.assertEqual(m._guardian_command(lease), '"'+EXE+'" -I -S -B "'+m.__file__+'" --_guardian')
        opens = [args for name,args in f.calls if name == "CreateFileW"]
        self.assertEqual(opens,[(EXE,0x80000000,1,None,3,0x00200000,None),
                                (DLL,0x80000000,1,None,3,0x00200000,None)])
        self.assertEqual([a for n,a in f.calls if n=="GetDriveTypeW"],[(EXE[:3],),(DLL[:3],)])
        self.assertIn(("OpenProcessToken",(0xffffffffffffffff,8)),f.calls)
        self.assertIn(("GetModuleHandleW",("python311.dll",)), f.calls)
        lease.close(f,l)
        self.assertEqual(f.closed,[101,202,201])
        self.assertEqual([o.value for o in l.owners],[None,None,None])
        with self.assertRaises(m._Failure):
            m._child_command(lease)

    def test_preflight_fails_before_any_image_open_on_elevation_or_job(self):
        for arch in ((0,0xaa64),(0x8664,0xaa64),(0x14c,0x8664)):
            f,l=Fake(),m._Ledger();f.arch=arch
            with self.assertRaisesRegex(m._Failure, "architecture_unverified"):
                verify(f,l)
            self.assertNotIn("OpenProcessToken",[n for n,_ in f.calls])
        for setting,value in (("elevation",1),("in_job",1)):
            f,l=Fake(),m._Ledger()
            setattr(f,setting,value)
            with self.assertRaises(m._Failure):
                verify(f,l)
            self.assertNotIn("CreateFileW",[n for n,_ in f.calls])
            self.assertEqual(f.closed,[101])
        f,l=Fake(),m._Ledger()
        f.fault["GetTokenInformation"]=0
        with self.assertRaises(m._Failure):
            verify(f,l)
        self.assertEqual(f.closed,[101])
        self.assertNotIn("IsProcessInJob",[n for n,_ in f.calls])

    def test_fixed_pin_values_and_lexical_local_path(self):
        for value in (None, m._Pin("A"*64,1,PIN.dll_sha256,2), m._Pin(PIN.exe_sha256,True,PIN.dll_sha256,2),
                      m._Pin(PIN.exe_sha256,0,PIN.dll_sha256,2), m._Pin(PIN.exe_sha256,2**31,PIN.dll_sha256,2)):
            self.assertFalse(m._pin_valid(value))
        for value in ("python.exe",r"\\server\x\python.exe",r"C:\a\..\python.exe",
                      r"C:\a.\python.exe",r"C:\NUL\python.exe",r"C:\a:stream\python.exe",
                      r'C:\a"b\python.exe',r"C:\a\pythonw.exe",r"C:/a/python.exe",
                      r"\\?\C:\a\python.exe","C:\\a\x00\\python.exe"):
            with self.subTest(value=value):
                with self.assertRaises(m._Failure):
                    m._local_path(value,"python.exe")
        self.assertEqual(m._local_path(EXE,"python.exe"),EXE)

    def test_pin_mismatch_reparse_cloud_or_inherit_rejected_and_owned_close(self):
        f,l=Fake(),m._Ledger()
        f.files[EXE]=b"x"*len(EXE_BYTES)
        with self.assertRaises(m._Failure):
            verify(f,l)
        self.assertEqual(f.closed,[101,201])
        for attr in (0x10,0x40,0x400,0x1000,0x40000,0x400000):
            f,l=Fake(),m._Ledger();f.info_flags=attr
            with self.assertRaises(m._Failure):
                verify(f,l)
            self.assertEqual(f.closed,[101,201])
        for attr,val in (("links",2),("inherit",1),("dll_path",r"D:\Other\python311.dll")):
            f,l=Fake(),m._Ledger();setattr(f,attr,val)
            with self.assertRaises(m._Failure):
                verify(f,l)
            self.assertIn(101,f.closed)

    def test_uncertain_acquisition_close_and_actor_loss_retain_ledger(self):
        f,l=Fake(),m._Ledger()
        f.fault["CreateFileW"]=RuntimeError("uncertain")
        with self.assertRaises(m._Failure):
            verify(f,l)
        self.assertEqual(l.pending,"pinned_image")
        self.assertTrue(l.unavailable)
        self.assertEqual(f.closed,[101])
        f,l=Fake(),m._Ledger()
        lease=verify(f,l)
        f.fault["CloseHandle"]=False  # invalid native BOOL shape, not proven return
        with self.assertRaises(m._Failure):
            lease.close(f,l)
        self.assertTrue(l.unavailable)
        self.assertTrue(lease.dll.close_pending)
        self.assertEqual([o.value for o in l.owners],[None,201,202])
        self.assertNotIn(("CloseHandle",(201,)),f.calls)
        f,l=Fake(),m._Ledger();lease=verify(f,l)
        f.fault["CloseHandle"]=0  # known returned FALSE, independently attempt peer close
        with self.assertRaises(m._Failure):
            lease.close(f,l)
        self.assertFalse(l.unavailable)
        self.assertFalse(lease.dll.close_pending)
        self.assertIn(("CloseHandle",(201,)),f.calls)
        self.assertEqual([o.value for o in l.owners],[None,201,202])

    def test_ledger_refuses_duplicate_or_foreign_handle_ownership(self):
        f,l=Fake(),m._Ledger()
        l.begin("test"); owner=l.adopt(100)
        l.begin("test")
        with self.assertRaisesRegex(m._Failure,"acquisition_unverified"):
            l.adopt(100)
        self.assertEqual(l.pending,"test")
        self.assertEqual(len(l.owners),1)
        external=m._Owned(200,"test")
        with self.assertRaisesRegex(m._Failure,"owner_unverified"):
            l.close_known(f,(external,))
        self.assertNotIn(("CloseHandle",(200,)),f.calls)
        self.assertIs(l.owners[0],owner)

    def test_failed_dll_preflight_preserves_or_closes_only_known_owned_handles(self):
        f,l=Fake(),m._Ledger()
        f.files[DLL]=b"x"*len(DLL_BYTES)
        with self.assertRaisesRegex(m._Failure,"image_pin_mismatch"):
            verify(f,l)
        self.assertEqual(f.closed,[101,202,201])
        self.assertEqual([o.value for o in l.owners],[None,None,None])
        class LateDll(Fake):
            def CreateFileW(self,path,*args):
                if path==DLL:
                    self._call("CreateFileW",path,*args)
                    raise OSError("unreturned open")
                return super().CreateFileW(path,*args)
        f,l=LateDll(),m._Ledger()
        with self.assertRaisesRegex(m._Failure,"cleanup_unverified"):
            verify(f,l)
        self.assertTrue(l.unavailable)
        self.assertEqual(l.pending,"pinned_image")
        self.assertEqual([o.value for o in l.owners],[None,201])
        self.assertEqual(f.closed,[101])

    def test_returned_image_calls_and_bounded_short_read_never_pass(self):
        for method,outcome in (("GetModuleFileNameW",32768),("GetModuleHandleW",0),
                               ("GetFinalPathNameByHandleW",32768),("GetHandleInformation",0),
                               ("GetFileInformationByHandle",0),("ReadFile",0),("IsWow64Process2",0)):
            f,l=Fake(),m._Ledger(); f.fault[method]=outcome
            with self.assertRaises(m._Failure):
                verify(f,l)
        class ShortRead(Fake):
            def ReadFile(self,handle,buffer,request,count,overlapped):
                self._call("ReadFile",handle,request,overlapped)
                c.memmove(buffer,b"x",1);out(count,1)
                return 1
        f,l=ShortRead(),m._Ledger()
        with self.assertRaisesRegex(m._Failure,"image_read_unverified"):
            verify(f,l)
        self.assertEqual(sum(n=="ReadFile" for n,_ in f.calls),1)
        self.assertEqual(f.closed,[101,201])

    def test_exact_current_pseudo_handle_and_fixed_drive_class_only(self):
        for value in (None, 0, 187, -1, True, 2**64-2, object()):
            f,l=Fake(),m._Ledger();f.current=value
            with self.assertRaisesRegex(m._Failure,"current_process_unverified"):
                verify(f,l)
            self.assertEqual([n for n,_ in f.calls],["GetCurrentProcess"])
            self.assertFalse(l.owners)
        for drive in (0,1,2,4,5,6,7,True,3.0,None):
            f,l=Fake(),m._Ledger();f.drive=drive
            with self.assertRaisesRegex(m._Failure,"image_drive_unverified"):
                verify(f,l)
            self.assertNotIn("CreateFileW",[n for n,_ in f.calls])
            self.assertEqual(f.closed,[101])

    def test_success_without_explicitly_written_zero_outputs_is_negative(self):
        class Arch(Fake):
            def IsWow64Process2(self,current,process,native):
                self._call("IsWow64Process2",current)
                out(native,0x8664)
                return 1
        class Token(Fake):
            def GetTokenInformation(self, token, kind, ptr, size, returned):
                self._call("GetTokenInformation",token,kind,size)
                out(returned,size)
                return 1
        class TokenLength(Fake):
            def GetTokenInformation(self,token,kind,ptr,size,returned):
                ptr._obj.TokenIsElevated=0
                return 1
        class Job(Fake):
            def IsProcessInJob(self,current,job,ptr):
                self._call("IsProcessInJob",current,job)
                return 1
        class Flags(Fake):
            def GetHandleInformation(self,handle,ptr):
                self._call("GetHandleInformation",handle)
                return 1
        class ReadCount(Fake):
            def ReadFile(self,handle,buffer,request,count,overlapped):
                self._call("ReadFile",handle,request,overlapped)
                return 1
        class EOFCount(Fake):
            def ReadFile(self,handle,buffer,request,count,overlapped):
                if self.offsets[handle] == len(self.files[self.opened[handle]]):
                    self._call("ReadFile",handle,request,overlapped)
                    return 1
                return super().ReadFile(handle,buffer,request,count,overlapped)
        for cls,reason in ((Arch,"architecture_unverified"),(Token,"token_unverified"),
                           (TokenLength,"token_unverified"),(Job,"parent_job_unverified"),
                           (Flags,"image_handle_unverified"),(ReadCount,"image_read_unverified"),
                           (EOFCount,"image_size_unverified")):
            with self.subTest(case=cls.__name__):
                f,l=cls(),m._Ledger()
                with self.assertRaisesRegex(m._Failure,reason):
                    verify(f,l)

    def test_partial_file_info_cannot_equal_default_buffer(self):
        class Partial(Fake):
            def GetFileInformationByHandle(self, handle, ptr):
                v=ptr._obj
                v.dwFileAttributes=0x80
                v.nNumberOfLinks=1
                v.nFileSizeHigh=0
                v.nFileSizeLow=len(self.files[self.opened[handle]])
                return 1
        f,l=Partial(),m._Ledger()
        with self.assertRaisesRegex(m._Failure,"image_identity_unverified"):
            verify(f,l)
        self.assertEqual(f.closed,[101,201])
        for field in ("dwVolumeSerialNumber","nFileIndexHigh","nFileIndexLow",
                      "nFileSizeHigh","nFileSizeLow","dwFileAttributes","nNumberOfLinks",
                      "writeHigh","writeLow"):
            class Omit(Fake):
                def GetFileInformationByHandle(self,handle,ptr):
                    result=super().GetFileInformationByHandle(handle,ptr)
                    v=ptr._obj
                    if field=="writeHigh":
                        v.ftLastWriteTime.dwHighDateTime=0xffffffff
                    elif field=="writeLow":
                        v.ftLastWriteTime.dwLowDateTime=0xffffffff
                    else:
                        setattr(v,field,0xffffffff)
                    return result
            f,l=Omit(),m._Ledger()
            with self.assertRaisesRegex(m._Failure,"image_identity_unverified"):
                verify(f,l)

    def test_unproven_return_exceptions_redacted_sticky_no_later_close_or_retry(self):
        private_message="PRIVATE diagnostic must not be reported"
        for exc_type in (TypeError,OverflowError,c.ArgumentError,AttributeError,KeyError,
                         ZeroDivisionError,RuntimeError,OSError,KeyboardInterrupt,Exception):
            for pairs in (2,1):
                f,l=Fake(),m._Ledger()
                l.begin("image"); first=l.adopt(201)
                l.begin("image"); second=l.adopt(202)
                f.fault["CloseHandle"]=exc_type(private_message)
                owners=(first,second) if pairs==2 else (first,)
                with self.assertRaisesRegex(m._Failure,"^cleanup_unverified$") as err:
                    l.close_known(f,owners)
                self.assertNotIn(private_message,str(err.exception))
                self.assertTrue(l.unavailable)
                self.assertTrue(first.close_pending)
                self.assertFalse(second.close_pending)
                self.assertEqual([first.value,second.value],[201,202])
                self.assertEqual(f.calls,[("CloseHandle",(201,))])
                with self.assertRaisesRegex(m._Failure,"^cleanup_unverified$"):
                    l.close_known(f,(second,))
                self.assertEqual(f.calls,[("CloseHandle",(201,))])
                with self.assertRaisesRegex(m._Failure,"actor_unavailable"):
                    l.call(f.GetCurrentProcess)
                self.assertEqual(f.calls,[("CloseHandle",(201,))])
            f,l=Fake(),m._Ledger();f.fault["GetModuleHandleW"]=exc_type(private_message)
            with self.assertRaisesRegex(m._Failure,"^native_return_unverified$"):
                l.call(f.GetModuleHandleW,"python311.dll")
            self.assertTrue(l.unavailable)
            with self.assertRaisesRegex(m._Failure,"actor_unavailable"):
                l.call(f.GetCurrentProcess)

    def test_partial_creation_never_adopts_ambiguous_output_or_retries(self):
        for status, proc, thread, expected in ((1, 10, 20,(10,20)),
                                               (1,10,None,(10,None)),
                                               (1,None,20,(None,20)),
                                               (1,10,10,(10,None)),
                                               (0,10,20,(None,None)),
                                               (True,10,20,(None,None))):
            owner=m._Creation(); owner.begin()
            info=m.PROCESS_INFORMATION(proc,thread,999,998)
            if expected==(10,20):
                owner.adopt(status,info)
                self.assertFalse(owner.pending)
            else:
                with self.assertRaises(m._Failure):
                    owner.adopt(status,info)
                self.assertTrue(owner.pending)
            self.assertEqual((owner.process.value if owner.process else None,
                              owner.thread.value if owner.thread else None),expected)
            with self.assertRaises(m._Failure):
                owner.adopt(1,m.PROCESS_INFORMATION(30,40,0,0))
            with self.assertRaises(m._Failure):
                owner.begin()
