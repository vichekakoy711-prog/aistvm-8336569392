// aistvm-monitor: endpoint /metrics nhẹ cho bot AISTVM đọc qua Tailscale.
// Chỉ dùng mscorlib + System.dll để biên dịch được bằng csc.exe của .NET Framework
// (csc trong image GitHub chỉ có C# 5, không string interpolation).
// Dùng: aistvm-monitor.exe <ip-tailscale> <port>
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

internal static class Monitor
{
    [StructLayout(LayoutKind.Sequential)]
    private struct FileTime
    {
        public uint Low;
        public uint High;

        public ulong Value
        {
            get { return ((ulong)High << 32) | Low; }
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CorePerf
    {
        public long Idle;
        public long Kernel;
        public long User;
        public long Dpc;
        public long Interrupt;
        public long InterruptCount;
    }

    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(int infoClass, IntPtr info, int length, out int returnLength);

    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryStatus
    {
        public uint Length;
        public uint MemoryLoad;
        public ulong TotalPhys;
        public ulong AvailPhys;
        public ulong TotalPageFile;
        public ulong AvailPageFile;
        public ulong TotalVirtual;
        public ulong AvailVirtual;
        public ulong AvailExtendedVirtual;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetSystemTimes(out FileTime idle, out FileTime kernel, out FileTime user);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GlobalMemoryStatusEx(ref MemoryStatus status);

    private static readonly object Sync = new object();
    private static double _cpuPercent;
    private static double[] _cores = new double[0];
    private static string _topProcs = "";
    private static double _diskActive = -1;
    private static double _diskRead = -1;
    private static double _diskWrite = -1;
    private static PerformanceCounter _diskTimeCounter;
    private static PerformanceCounter _diskReadCounter;
    private static PerformanceCounter _diskWriteCounter;
    private static Dictionary<int, TimeSpan> _prevProcCpu = new Dictionary<int, TimeSpan>();
    private static bool _sampling = true;

    private sealed class ProcRow
    {
        public string Name;
        public double Cpu;
        public double RamMb;

        public ProcRow(string name, double cpu, double ramMb)
        {
            Name = name;
            Cpu = cpu;
            RamMb = ramMb;
        }
    }

    private static void SampleCpu()
    {
        FileTime idle, kernel, user;
        if (!GetSystemTimes(out idle, out kernel, out user))
        {
            return;
        }

        ulong prevIdle = idle.Value;
        ulong prevKernel = kernel.Value;
        ulong prevUser = user.Value;
        while (_sampling)
        {
            Thread.Sleep(1000);
            FileTime idle2, kernel2, user2;
            if (!GetSystemTimes(out idle2, out kernel2, out user2))
            {
                continue;
            }

            ulong idleDelta = idle2.Value - prevIdle;
            ulong totalDelta = (kernel2.Value - prevKernel) + (user2.Value - prevUser);
            prevIdle = idle2.Value;
            prevKernel = kernel2.Value;
            prevUser = user2.Value;
            if (totalDelta == 0)
            {
                continue;
            }

            double busy = 100.0 * (double)(totalDelta - Math.Min(idleDelta, totalDelta)) / (double)totalDelta;
            lock (Sync)
            {
                _cpuPercent = Math.Round(busy, 1);
            }

            SampleCores();
            SampleProcesses();
            SampleDisk();
        }
    }

    private static void SampleCores()
    {
        try
        {
            int count = Math.Max(1, Environment.ProcessorCount);
            int size = Marshal.SizeOf(typeof(CorePerf));
            IntPtr buffer = Marshal.AllocHGlobal(size * count);
            try
            {
                int returned;
                int status = NtQuerySystemInformation(8, buffer, size * count, out returned);
                if (status != 0)
                {
                    return;
                }

                int cores = returned / size;
                if (cores <= 0)
                {
                    return;
                }

                double[] values = new double[cores];
                for (int i = 0; i < cores; i++)
                {
                    IntPtr item = new IntPtr(buffer.ToInt64() + i * size);
                    CorePerf info = (CorePerf)Marshal.PtrToStructure(item, typeof(CorePerf));
                    long total = info.Idle + info.Kernel + info.User;
                    long busy = info.Kernel + info.User - info.Idle;
                    values[i] = total <= 0 ? 0 : Math.Round(Math.Max(0, Math.Min(100, 100.0 * busy / total)), 1);
                }

                lock (Sync)
                {
                    _cores = values;
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        catch (Exception)
        {
            // Máy không cho đọc số liệu từng nhân: bỏ qua, vẫn còn cpu_percent tổng.
        }
    }

    private static void SampleProcesses()
    {
        try
        {
            int cores = Math.Max(1, Environment.ProcessorCount);
            Dictionary<int, TimeSpan> next = new Dictionary<int, TimeSpan>();
            List<ProcRow> rows = new List<ProcRow>();
            Process[] all = Process.GetProcesses();
            foreach (Process proc in all)
            {
                try
                {
                    TimeSpan current = proc.TotalProcessorTime;
                    next[proc.Id] = current;
                    double cpu = 0;
                    TimeSpan previous;
                    if (_prevProcCpu.TryGetValue(proc.Id, out previous))
                    {
                        double deltaMs = (current - previous).TotalMilliseconds;
                        cpu = Math.Round(100.0 * deltaMs / (1000.0 * cores), 1);
                    }

                    double ramMb = Math.Round(proc.WorkingSet64 / 1048576.0, 0);
                    if (ramMb > 0 || cpu > 0)
                    {
                        rows.Add(new ProcRow(proc.ProcessName, cpu, ramMb));
                    }
                }
                catch (Exception)
                {
                    // Process hệ thống có thể chặn đọc thời gian CPU.
                }
                finally
                {
                    proc.Dispose();
                }
            }

            _prevProcCpu = next;
            rows.Sort(delegate(ProcRow a, ProcRow b) { return b.Cpu.CompareTo(a.Cpu); });

            StringBuilder json = new StringBuilder();
            int max = Math.Min(6, rows.Count);
            for (int i = 0; i < max; i++)
            {
                if (i > 0)
                {
                    json.Append(',');
                }

                string name = rows[i].Name.Replace("\\", "\\\\").Replace("\"", "");
                json.AppendFormat(CultureInfo.InvariantCulture,
                    "{{\"name\":\"{0}\",\"cpu\":{1},\"ram_mb\":{2}}}",
                    name,
                    rows[i].Cpu.ToString("0.0", CultureInfo.InvariantCulture),
                    rows[i].RamMb.ToString("0", CultureInfo.InvariantCulture));
            }

            lock (Sync)
            {
                _topProcs = json.ToString();
            }
        }
        catch (Exception)
        {
            // Không đọc được danh sách tiến trình: bỏ qua.
        }
    }

    private static void SampleDisk()
    {
        try
        {
            if (_diskTimeCounter == null)
            {
                _diskTimeCounter = new PerformanceCounter("PhysicalDisk", "% Disk Time", "_Total", true);
                _diskReadCounter = new PerformanceCounter("PhysicalDisk", "Disk Read Bytes/sec", "_Total", true);
                _diskWriteCounter = new PerformanceCounter("PhysicalDisk", "Disk Write Bytes/sec", "_Total", true);
                // Bộ đếm tốc độ cần hai lần đọc mới có giá trị.
                _diskTimeCounter.NextValue();
                _diskReadCounter.NextValue();
                _diskWriteCounter.NextValue();
                return;
            }

            double active = Math.Min(100.0, Math.Max(0.0, _diskTimeCounter.NextValue()));
            double read = Math.Max(0.0, _diskReadCounter.NextValue()) / 1048576.0;
            double write = Math.Max(0.0, _diskWriteCounter.NextValue()) / 1048576.0;
            lock (Sync)
            {
                _diskActive = Math.Round(active, 1);
                _diskRead = Math.Round(read, 1);
                _diskWrite = Math.Round(write, 1);
            }
        }
        catch (Exception)
        {
            lock (Sync)
            {
                _diskActive = -1;
            }
        }
    }

    private static double Gb(ulong bytes)
    {
        return Math.Round((double)bytes / 1073741824.0, 1);
    }

    private static string MetricsJson()
    {
        MemoryStatus status = new MemoryStatus();
        status.Length = (uint)Marshal.SizeOf(typeof(MemoryStatus));
        ulong totalRam = 0;
        ulong availRam = 0;
        if (GlobalMemoryStatusEx(ref status))
        {
            totalRam = status.TotalPhys;
            availRam = status.AvailPhys;
        }

        long freeDisk = 0;
        long totalDisk = 0;
        try
        {
            string root = Path.GetPathRoot(Environment.SystemDirectory);
            DriveInfo drive = new DriveInfo(root);
            freeDisk = drive.TotalFreeSpace;
            totalDisk = drive.TotalSize;
        }
        catch (Exception)
        {
            // Đĩa không đọc được: trả 0 để bot vẫn nhận được phản hồi hợp lệ.
        }

        double cpu;
        lock (Sync)
        {
            cpu = _cpuPercent;
        }

        double ramUsed = Gb(totalRam - Math.Min(availRam, totalRam));
        double ramTotal = Gb(totalRam);
        double diskFree = Gb((ulong)Math.Max(0, freeDisk));
        double diskTotal = Gb((ulong)Math.Max(0, totalDisk));
        double ramPercent = ramTotal <= 0 ? 0 : Math.Round(100.0 * ramUsed / ramTotal, 1);
        double diskPercent = diskTotal <= 0 ? 0 : Math.Round(100.0 * (diskTotal - diskFree) / diskTotal, 1);

        CultureInfo c = CultureInfo.InvariantCulture;
        StringBuilder json = new StringBuilder();
        json.Append('{');
        json.AppendFormat(c, "\"cpu_percent\":{0},", cpu.ToString("0.0", c));
        json.AppendFormat(c, "\"ram_used_gb\":{0},", ramUsed.ToString("0.0", c));
        json.AppendFormat(c, "\"ram_total_gb\":{0},", ramTotal.ToString("0.0", c));
        json.AppendFormat(c, "\"ram_percent\":{0},", ramPercent.ToString("0.0", c));
        json.AppendFormat(c, "\"disk_free_gb\":{0},", diskFree.ToString("0.0", c));
        json.AppendFormat(c, "\"disk_total_gb\":{0},", diskTotal.ToString("0.0", c));
        json.AppendFormat(c, "\"disk_percent\":{0},", diskPercent.ToString("0.0", c));
        int coreCount;
        double[] cores;
        string procs;
        double diskActive;
        double diskRead;
        double diskWrite;
        lock (Sync)
        {
            coreCount = _cores.Length > 0 ? _cores.Length : Environment.ProcessorCount;
            cores = _cores;
            procs = _topProcs;
            diskActive = _diskActive;
            diskRead = _diskRead;
            diskWrite = _diskWrite;
        }

        json.AppendFormat(c, "\"core_count\":{0},", coreCount);
        json.Append("\"cores\":[");
        for (int i = 0; i < cores.Length; i++)
        {
            if (i > 0)
            {
                json.Append(',');
            }

            json.Append(cores[i].ToString("0.0", c));
        }

        json.Append("],");
        json.AppendFormat(c, "\"procs\":[{0}],", procs);
        if (diskActive >= 0)
        {
            json.AppendFormat(c, "\"disk_active_percent\":{0},", diskActive.ToString("0.0", c));
            json.AppendFormat(c, "\"disk_read_mbps\":{0},", diskRead.ToString("0.0", c));
            json.AppendFormat(c, "\"disk_write_mbps\":{0},", diskWrite.ToString("0.0", c));
        }

        json.AppendFormat(c, "\"uptime_seconds\":{0},", (long)(Environment.TickCount / 1000));
        json.AppendFormat(c, "\"timestamp\":\"{0}\"", DateTime.UtcNow.ToString("o", c));
        json.Append('}');
        return json.ToString();
    }

    private static void Reply(HttpListenerContext context, int code, string body, string contentType)
    {
        byte[] data = Encoding.UTF8.GetBytes(body);
        context.Response.StatusCode = code;
        context.Response.ContentType = contentType;
        context.Response.ContentLength64 = data.Length;
        context.Response.OutputStream.Write(data, 0, data.Length);
        context.Response.OutputStream.Close();
    }

    public static int Main(string[] args)
    {
        if (args.Length < 2)
        {
            Console.Error.WriteLine("usage: aistvm-monitor <ip> <port>");
            return 2;
        }

        string host = args[0];
        int port;
        if (!int.TryParse(args[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out port))
        {
            Console.Error.WriteLine("port không hợp lệ");
            return 2;
        }

        Thread sampler = new Thread(SampleCpu);
        sampler.IsBackground = true;
        sampler.Start();
        Thread.Sleep(1200); // lấy mẫu CPU đầu tiên trước khi phục vụ request

        HttpListener listener = new HttpListener();
        string prefix = String.Format(CultureInfo.InvariantCulture, "http://{0}:{1}/", host, port);
        listener.Prefixes.Add(prefix);
        try
        {
            listener.Start();
        }
        catch (Exception exc)
        {
            Console.Error.WriteLine("không mở được " + prefix + ": " + exc.Message);
            return 1;
        }

        Console.WriteLine("aistvm-monitor nghe tại " + prefix);
        while (true)
        {
            HttpListenerContext context;
            try
            {
                context = listener.GetContext();
            }
            catch (Exception)
            {
                break;
            }

            try
            {
                string path = context.Request.Url.AbsolutePath.TrimEnd('/');
                if (path == "/metrics")
                {
                    Reply(context, 200, MetricsJson(), "application/json; charset=utf-8");
                }
                else if (path == "" || path == "/healthz")
                {
                    Reply(context, 200, "ok", "text/plain; charset=utf-8");
                }
                else
                {
                    Reply(context, 404, "not found", "text/plain; charset=utf-8");
                }
            }
            catch (Exception)
            {
                // Một request lỗi không được làm chết agent.
            }
        }

        _sampling = false;
        try
        {
            listener.Stop();
        }
        catch (Exception)
        {
        }

        return 0;
    }
}
