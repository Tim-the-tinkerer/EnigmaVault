using System.IO;
using System.Windows;
using System.Windows.Threading;

namespace EnigmaVault;

public partial class App : Application
{
    public static List<string> PendingOpenFiles { get; } = [];

    private void Application_Startup(object sender, StartupEventArgs e)
    {
        DispatcherUnhandledException += Application_DispatcherUnhandledException;
        CollectCommandLineFiles(e.Args);

        var mainWindow = new MainWindow();
        MainWindow = mainWindow;
        mainWindow.Show();
    }

    private void Application_DispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        var ex = e.Exception;
        var detail = ex.GetType().Name + ": " + ex.Message;
        if (ex.InnerException is not null)
            detail += "\n\nInner: " + ex.InnerException.GetType().Name + ": " + ex.InnerException.Message;
        if (!string.IsNullOrEmpty(ex.StackTrace))
        {
            var stack = ex.StackTrace;
            if (stack.Length > 1200)
                stack = stack[..1200] + "\n…";
            detail += "\n\n" + stack;
        }

        MessageBox.Show(
            detail,
            "EnigmaVault Error",
            MessageBoxButton.OK,
            MessageBoxImage.Error);
        e.Handled = true;
    }

    private static void CollectCommandLineFiles(string[] args)
    {
        foreach (var arg in args)
        {
            if (string.IsNullOrWhiteSpace(arg))
                continue;

            string path;
            try
            {
                path = Path.GetFullPath(Environment.ExpandEnvironmentVariables(arg));
            }
            catch
            {
                continue;
            }

            if (ReadableFile.CanRead(path))
                PendingOpenFiles.Add(path);
        }
    }
}