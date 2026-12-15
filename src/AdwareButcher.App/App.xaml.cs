using System.IO;
using System.Windows;
using System.Windows.Threading;
using AdwareButcher.Core.Util;

namespace AdwareButcher.App;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
            DiagnosticReport.WriteException(
                args.ExceptionObject as Exception ?? new InvalidOperationException("非异常对象: " + args.ExceptionObject),
                "AppDomain 未处理异常");
        TaskScheduler.UnobservedTaskException += (_, args) =>
        {
            DiagnosticReport.WriteException(args.Exception, "TaskScheduler 未观察异常");
            args.SetObserved();
        };
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        string? report = DiagnosticReport.WriteException(e.Exception, "UI 线程未处理异常");
        string detail = report is null
            ? "\n\n错误报告文件生成失败，详细信息已尝试写入日志。"
            : $"\n\n错误报告已生成：\n{report}\n\n请把该文件发给开发者用于排查。";
        MessageBox.Show(e.Exception.Message + detail, "程序出错",
            MessageBoxButton.OK, MessageBoxImage.Error);
        e.Handled = true;
    }
}
