// Native Windows LPAC broker. No repository code is loaded into this process.
using System;
using System.IO;
using System.Text;
using System.Linq;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using System.Web.Script.Serialization;
using Microsoft.Win32.SafeHandles;

class Isolate {
 [StructLayout(LayoutKind.Sequential)] struct SA { public int size; public IntPtr sd; public int inherit; }
 [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] struct SI { public int cb; public string reserved,desktop,title; public int x,y,cx,cy,charsX,charsY,fill,flags; public short show,reserved2; public IntPtr reservedPtr,input,output,error; }
 [StructLayout(LayoutKind.Sequential)] struct SIX { public SI si; public IntPtr attrs; }
 [StructLayout(LayoutKind.Sequential)] struct PI { public IntPtr process,thread; public int pid,tid; }
 [StructLayout(LayoutKind.Sequential)] struct CAPS { public IntPtr sid,capabilities; public int count,reserved; }
 [StructLayout(LayoutKind.Sequential)] struct BASIC { public long processTime,jobTime; public uint flags; public UIntPtr min,max; public uint active; public UIntPtr affinity; public uint priority,scheduling; }
 [StructLayout(LayoutKind.Sequential)] struct IO { public ulong readOps,writeOps,otherOps,readBytes,writeBytes,otherBytes; }
 [StructLayout(LayoutKind.Sequential)] struct LIMITS { public BASIC basic; public IO io; public UIntPtr processMemory,jobMemory,peakProcess,peakJob; }
 [DllImport("userenv.dll",CharSet=CharSet.Unicode)] static extern int CreateAppContainerProfile(string n,string d,string desc,IntPtr caps,uint count,out IntPtr sid);
 [DllImport("userenv.dll",CharSet=CharSet.Unicode)] static extern int DeleteAppContainerProfile(string n);
 [DllImport("advapi32.dll")] static extern IntPtr FreeSid(IntPtr sid);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool InitializeProcThreadAttributeList(IntPtr list,int count,int flags,ref IntPtr size);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool UpdateProcThreadAttribute(IntPtr list,uint flags,IntPtr attr,IntPtr val,IntPtr size,IntPtr previous,IntPtr returned);
 [DllImport("kernel32.dll")] static extern void DeleteProcThreadAttributeList(IntPtr list);
 [DllImport("kernel32.dll",SetLastError=true,CharSet=CharSet.Unicode)] static extern bool CreateProcessW(string app,StringBuilder cmd,IntPtr pa,IntPtr ta,bool inherit,uint flags,IntPtr env,string cwd,ref SIX si,out PI pi);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool CreatePipe(out IntPtr read,out IntPtr write,ref SA sa,int size);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetHandleInformation(IntPtr h,int mask,int flags);
 [DllImport("kernel32.dll",SetLastError=true,CharSet=CharSet.Unicode)] static extern IntPtr CreateFileW(string path,uint access,uint share,ref SA sa,uint creation,uint attrs,IntPtr template);
 [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr CreateJobObject(IntPtr sa,string name);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetInformationJobObject(IntPtr h,int cls,ref LIMITS info,int size);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool AssignProcessToJobObject(IntPtr job,IntPtr proc);
 [DllImport("kernel32.dll")] static extern bool TerminateJobObject(IntPtr h,uint exit);
 [DllImport("kernel32.dll")] static extern bool TerminateProcess(IntPtr h,uint exit);
 [DllImport("kernel32.dll")] static extern uint ResumeThread(IntPtr h);
 [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr h,uint ms);
 [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr h,out uint code);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool OpenProcessToken(IntPtr h,uint access,out IntPtr token);
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool GetTokenInformation(IntPtr h,int cls,IntPtr buf,int size,out int returned);
 static void Check(bool ok,string what) { if(!ok) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(),what); }
 static string Quote(string s) { var b=new StringBuilder("\""); int slashes=0; foreach(char ch in s) {if(ch=='\\') {slashes++;continue;} if(ch=='\"') {b.Append('\\',slashes*2+1);b.Append(ch);} else {b.Append('\\',slashes);b.Append(ch);} slashes=0;} b.Append('\\',slashes*2);b.Append('"');return b.ToString(); }
 static void Grant(string p,SecurityIdentifier sid,FileSystemRights rights) {
  var d=new DirectoryInfo(p); var acl=d.GetAccessControl();
  acl.AddAccessRule(new FileSystemAccessRule(sid,rights,InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow)); d.SetAccessControl(acl);
 }
 static void Revoke(string p,SecurityIdentifier sid) {
  try { var d=new DirectoryInfo(p); var acl=d.GetAccessControl(); acl.PurgeAccessRules(sid); d.SetAccessControl(acl); } catch {}
 }
 static int bytes=0,cap=0; static IntPtr job=IntPtr.Zero;
 static Thread Capture(IntPtr pipe,MemoryStream output) {
  var t=new Thread(()=>{ try {using(var stream=new FileStream(new SafeFileHandle(pipe,true),FileAccess.Read)) {var b=new byte[4096]; int n; while((n=stream.Read(b,0,b.Length))>0) {int total=Interlocked.Add(ref bytes,n); int keep=Math.Max(0,Math.Min(n,cap-(total-n))); if(keep>0) output.Write(b,0,keep); if(total>cap) {TerminateJobObject(job,122); break;}}}} catch {} }); t.IsBackground=true; t.Start(); return t;
 }
 static void Main(string[] args) {
  var json=new JavaScriptSerializer(); PI pi=new PI(); IntPtr sid=IntPtr.Zero,attrs=IntPtr.Zero,env=IntPtr.Zero,capsPtr=IntPtr.Zero,lpac=IntPtr.Zero,handles=IntPtr.Zero,token=IntPtr.Zero,outR=IntPtr.Zero,outW=IntPtr.Zero,errR=IntPtr.Zero,errW=IntPtr.Zero,input=IntPtr.Zero;
  string profile="CodingSandbox."+Guid.NewGuid().ToString("N"),workspace=null,runtime=null,temp=null; SecurityIdentifier identity=null; bool launched=false;
  try {
   var c=json.Deserialize<Dictionary<string,object>>(File.ReadAllText(args[0])); workspace=(string)c["workspace"]; runtime=(string)c["runtime"]; temp=(string)c["temp"];
   int timeout=Convert.ToInt32(c["timeout_ms"]); cap=Convert.ToInt32(c["output_bytes"]);
   if(timeout<100||timeout>30000||cap<128||cap>1048576) throw new Exception("Invalid bounds");
   int hr=CreateAppContainerProfile(profile,profile,"Offline coding workspace",IntPtr.Zero,0,out sid); if(hr!=0) Marshal.ThrowExceptionForHR(hr);
   identity=new SecurityIdentifier(sid); Grant(runtime,identity,FileSystemRights.ReadAndExecute); Grant(workspace,identity,FileSystemRights.Modify); Grant(temp,identity,FileSystemRights.Modify);
   var sa=new SA{size=Marshal.SizeOf(typeof(SA)),inherit=1}; Check(CreatePipe(out outR,out outW,ref sa,0),"stdout pipe"); Check(CreatePipe(out errR,out errW,ref sa,0),"stderr pipe");
   Check(SetHandleInformation(outR,1,0),"stdout inheritance"); Check(SetHandleInformation(errR,1,0),"stderr inheritance");
   input=CreateFileW("NUL",0x80000000,3,ref sa,3,0,IntPtr.Zero); Check(input!=new IntPtr(-1),"stdin");
   IntPtr size=IntPtr.Zero; InitializeProcThreadAttributeList(IntPtr.Zero,3,0,ref size); attrs=Marshal.AllocHGlobal(size); Check(InitializeProcThreadAttributeList(attrs,3,0,ref size),"attributes");
   var caps=new CAPS{sid=sid}; capsPtr=Marshal.AllocHGlobal(Marshal.SizeOf(caps)); Marshal.StructureToPtr(caps,capsPtr,false);
   Check(UpdateProcThreadAttribute(attrs,0,new IntPtr(0x20009),capsPtr,new IntPtr(Marshal.SizeOf(caps)),IntPtr.Zero,IntPtr.Zero),"AppContainer");
   lpac=Marshal.AllocHGlobal(4); Marshal.WriteInt32(lpac,1); Check(UpdateProcThreadAttribute(attrs,0,new IntPtr(0x2000e),lpac,new IntPtr(4),IntPtr.Zero,IntPtr.Zero),"LPAC");
   handles=Marshal.AllocHGlobal(IntPtr.Size*3); Marshal.WriteIntPtr(handles,0,input); Marshal.WriteIntPtr(handles,IntPtr.Size,outW); Marshal.WriteIntPtr(handles,IntPtr.Size*2,errW);
   Check(UpdateProcThreadAttribute(attrs,0,new IntPtr(0x20002),handles,new IntPtr(IntPtr.Size*3),IntPtr.Zero,IntPtr.Zero),"handle list");
   var si=new SIX(); si.si.cb=Marshal.SizeOf(si); si.si.desktop=""; si.si.flags=0x100; si.si.input=input; si.si.output=outW; si.si.error=errW; si.attrs=attrs;
   string exe=Path.Combine(runtime,"python.exe"); var values=(System.Collections.ArrayList)c["argv"]; string command=Quote(exe)+" "+String.Join(" ",values.Cast<object>().Select(x=>Quote((string)x)));
   string system=Environment.GetFolderPath(Environment.SpecialFolder.Windows); string envText="LOCALAPPDATA="+Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)+"\0SYSTEMROOT="+system+"\0WINDIR="+system+"\0TEMP="+temp+"\0TMP="+temp+"\0PYTHONIOENCODING=utf-8\0PYTHONUTF8=1\0\0"; env=Marshal.StringToHGlobalUni(envText);
   job=CreateJobObject(IntPtr.Zero,null); Check(job!=IntPtr.Zero,"job"); var limits=new LIMITS(); limits.basic.flags=0x2000|0x100|0x200|0x8|0x2; limits.basic.active=1; limits.basic.processTime=100000000; limits.processMemory=new UIntPtr(268435456); limits.jobMemory=new UIntPtr(268435456);
   Check(SetInformationJobObject(job,9,ref limits,Marshal.SizeOf(limits)),"job bounds");
   Check(CreateProcessW(exe,new StringBuilder(command),IntPtr.Zero,IntPtr.Zero,true,0x80000|0x400|0x4|0x8,env,workspace,ref si,out pi),"isolated process"); launched=true;
   Check(AssignProcessToJobObject(job,pi.process),"job assignment"); Check(OpenProcessToken(pi.process,8,out token),"process token");
   IntPtr buf=Marshal.AllocHGlobal(64); int returned; try {Check(GetTokenInformation(token,29,buf,64,out returned),"AppContainer evidence"); if(Marshal.ReadInt32(buf)!=1) throw new Exception("Not AppContainer"); Check(GetTokenInformation(token,30,buf,64,out returned),"Capability evidence");if(Marshal.ReadInt32(buf)!=0) throw new Exception("Unexpected capabilities");} finally {Marshal.FreeHGlobal(buf);}
   CloseHandle(outW);outW=IntPtr.Zero;CloseHandle(errW);errW=IntPtr.Zero;CloseHandle(input);input=IntPtr.Zero;
   var stdout=new MemoryStream();var stderr=new MemoryStream();var t1=Capture(outR,stdout);outR=IntPtr.Zero;var t2=Capture(errR,stderr);errR=IntPtr.Zero;
   var watch=Stopwatch.StartNew(); Check(ResumeThread(pi.thread)!=0xffffffff,"resume"); bool timed=WaitForSingleObject(pi.process,(uint)timeout)==258; if(timed) TerminateJobObject(job,1460); WaitForSingleObject(pi.process,5000); TerminateJobObject(job,0); t1.Join(5000);t2.Join(5000);uint exit;GetExitCodeProcess(pi.process,out exit);
   Console.WriteLine(json.Serialize(new {ok=true,exit_code=exit,stdout=Encoding.UTF8.GetString(stdout.ToArray()),stderr=Encoding.UTF8.GetString(stderr.ToArray()),timed_out=timed,output_limited=bytes>cap,latency_ms=watch.ElapsedMilliseconds,isolation="windows-lpac",appcontainer=true,capabilities=0,active_process_limit=1,memory_bytes=268435456}));
  } catch(Exception e) {if(launched) TerminateProcess(pi.process,1);Console.WriteLine(json.Serialize(new {ok=false,error=e.Message,native_error=e is System.ComponentModel.Win32Exception ? ((System.ComponentModel.Win32Exception)e).NativeErrorCode : 0}));Environment.ExitCode=1;}
  finally {
   if(job!=IntPtr.Zero) {TerminateJobObject(job,1);CloseHandle(job);} foreach(var h in new[]{pi.process,pi.thread,token,outR,outW,errR,errW,input}) if(h!=IntPtr.Zero) CloseHandle(h);
   if(attrs!=IntPtr.Zero) {DeleteProcThreadAttributeList(attrs);Marshal.FreeHGlobal(attrs);} foreach(var p in new[]{env,capsPtr,lpac,handles}) if(p!=IntPtr.Zero) Marshal.FreeHGlobal(p);
   if(identity!=null) foreach(var p in new[]{runtime,workspace,temp}) Revoke(p,identity); if(sid!=IntPtr.Zero) FreeSid(sid); DeleteAppContainerProfile(profile);
  }
 }
}
