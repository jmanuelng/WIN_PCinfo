using System;
using System.Windows;

namespace WinPCInfo;

internal static class Program
{
    [STAThread]
    public static void Main()
    {
        var app = new Application { ShutdownMode = ShutdownMode.OnMainWindowClose };
        app.Run(new MainWindow(new ConsoleEngine()));
    }
}
