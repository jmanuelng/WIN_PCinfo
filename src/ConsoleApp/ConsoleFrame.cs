using System;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;

namespace WinPCInfo;

public partial class MainWindow
{
    private Brush Ink => (Brush)FindResource("Ink");
    private Brush Muted => (Brush)FindResource("Muted");
    private Brush Accent => (Brush)FindResource("Accent");
    private Brush Line => (Brush)FindResource("Line");
    private static readonly Brush Pale = new SolidColorBrush(Color.FromRgb(231, 242, 255));
    private static readonly Brush Amber = new SolidColorBrush(Color.FromRgb(139, 72, 8));

    // These are the line icons from the Console design, drawn in a 24-unit square.
    private static Viewbox Glyph(string symbol, Brush brush, double size = 20)
    {
        string path = symbol switch
        {
            "screen" => "M3 4H21V17H3Z M8 21H16 M12 17V21",
            "steps" => "M3 3H10V11H3Z M14 3H21V8H14Z M3 15H10V21H3Z M14 12H21V21H14Z",
            "options" => "M4 7H9 M13 7H20 M11 5A2 2 0 1 0 11.01 5 M4 17H14 M18 17H20 M16 15A2 2 0 1 0 16.01 15",
            "shield" => "M12 2L3 5V11Q3 18 12 22Q21 18 21 11V5Z M8 11L11 14L16 9",
            "clock" => "M12 2A10 10 0 1 0 12.01 2 M12 6V12L16 14",
            "report" => "M5 2H14L19 7V22H5Z M14 2V8H19 M9 12H15 M9 16H15",
            "user" => "M12 3A4 4 0 1 0 12.01 3 M4 21V19A8 6 0 0 1 20 19V21",
            "apps" => "M2 7L12 2L22 7L12 12Z M2 12L12 17L22 12 M2 17L12 22L22 17",
            "wifi" => "M2 8A15 15 0 0 1 22 8 M5 12A10 10 0 0 1 19 12 M8 16A6 6 0 0 1 16 16 M12 20V19.8",
            "lock" => "M5 10H19V21H5Z M8 10V7A4 4 0 0 1 16 7V10 M12 14V17",
            "warning" => "M12 3L2 21H22Z M12 9V14 M12 17V17.2",
            "arrow" => "M4 12H20 M13 5L20 12L13 19",
            "folder" => "M2 5H10L12 8H22V20H2Z",
            "check" => "M4 12L9 17L20 6",
            _ => throw new ArgumentException(nameof(symbol))
        };
        var canvas = new Canvas { Width = 24, Height = 24 };
        canvas.Children.Add(new Path
        {
            Data = Geometry.Parse(path), Stroke = brush, StrokeThickness = 1.8,
            StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round,
            StrokeLineJoin = PenLineJoin.Round
        });
        return new Viewbox { Child = canvas, Width = size, Height = size, VerticalAlignment = VerticalAlignment.Center };
    }

    private TextBlock Label(string content, double size = 15, Brush? color = null, bool bold = false) =>
        new()
        {
            Text = content, FontSize = size, Foreground = color ?? Ink, TextWrapping = TextWrapping.Wrap,
            FontWeight = bold ? FontWeights.SemiBold : FontWeights.Normal, VerticalAlignment = VerticalAlignment.Center
        };

    private static DockPanel WithIcon(UIElement child, string symbol, Brush color,
        double size = 20, bool top = false, bool after = false)
    {
        var icon = Glyph(symbol, color, size);
        icon.Margin = after ? new Thickness(9, 0, 0, 0) : new Thickness(0, top ? 2 : 0, 10, 0);
        if (top) icon.VerticalAlignment = VerticalAlignment.Top;
        DockPanel.SetDock(icon, after ? Dock.Right : Dock.Left);
        return new DockPanel { Children = { icon, child } };
    }

    private Border Frame(UIElement child, Brush? background = null, int padding = 0) => new()
    {
        Child = child, Background = background ?? Brushes.White, Padding = new Thickness(padding),
        BorderThickness = new Thickness(1), BorderBrush = Line, CornerRadius = new CornerRadius(8)
    };

    private Button ActionButton(string id, string caption, Action command, bool primary = false,
        string? symbol = null, bool sidebar = false)
    {
        var label = Label(caption, sidebar ? 13 : 15, primary ? Brushes.White : Ink, true);
        var button = Identify(new Button
        {
            Content = symbol is null ? label : WithIcon(label, symbol, label.Foreground, 18, after: symbol == "arrow"),
            Margin = sidebar ? new Thickness(0, 19, 0, 0) : new Thickness(0, 0, 10, 8),
            HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Center
        }, id, caption);
        if (primary) button.Style = (Style)FindResource("Primary");
        if (sidebar) button.Padding = new Thickness(10, 7, 10, 7);
        button.Click += (_, _) => command();
        return button;
    }

    private string Connection => localOnly
        ? T("Local Only", "Solo local")
        : T("Microsoft connectivity", "Conectividad de Microsoft");

    private string ReportLocale => reportSpanish ? "Español" : "English";

    private void BuildFrame()
    {
        ModeText.Text = engine.IsDemo ? T("Evaluation · Synthetic data", "Evaluación · Datos ficticios")
            : engine.IsLocalOnlyPilot ? T("Pilot 01.1 · Local Only", "Piloto 01.1 · Solo local")
            : T("Private build", "Versión privada");
        Footnote.Text = engine.IsDemo
            ? T("Fictional data only. No device scan, administrator request or assessment traffic.",
                "Solo datos ficticios. Sin análisis del equipo, solicitud de permisos ni tráfico de evaluación.")
            : T("Your results stay on this PC. Nothing is uploaded automatically.",
                "Los resultados se guardan en este equipo. No se envía nada automáticamente.");

        string[] labels = {
            T("Welcome", "Inicio"), T("Options", "Opciones"), T("Review", "Revisión"),
            T("Assessment", "Evaluación"), T("Results", "Resultados")
        };
        string[] icons = { "steps", "options", "shield", "clock", "report" };
        int current = page switch
        {
            Page.Welcome => 0,
            Page.Options => 1,
            Page.Review or Page.Declined => 2,
            Page.Running or Page.Cancelling or Page.ConfirmCancel or Page.Cancelled => 3,
            Page.Results or Page.Opening or Page.Viewing or Page.ClosingReport => 4,
            _ => -1
        };
        string stage = page switch
        {
            Page.Inspection => T("Previous run", "Ejecución anterior"),
            Page.Setup => T("Setup", "Preparación"),
            Page.Failure => T("Stopped", "Detenida"),
            Page.ShuttingDown => T("Closing", "Cerrando"),
            Page.Declined => T("Declined", "Rechazada"),
            Page.Cancelled => T("Cancelled", "Cancelada"),
            Page.Cancelling => T("Stopping", "Deteniendo"),
            _ => labels[current]
        };
        Eyebrow.Text = (ActualWidth is > 0 and < 760 ? stage : T("Comprehensive assessment", "Evaluación completa")).ToUpperInvariant();
        Rail.Children.Clear();
        var device = new StackPanel();
        device.Children.Add(Label(existing ? T("Saved report", "Informe guardado")
            : engine.IsDemo ? T("Example PC", "Equipo de ejemplo") : T("This PC", "Este equipo"), 16, Ink, true));
        device.Children.Add(Label(existing ? "WIN-PCInfo" : "Windows", 13, Muted));
        var identity = WithIcon(device, existing ? "report" : "screen", Accent, 36);
        identity.Margin = new Thickness(5, 0, 0, 30);
        DockPanel.SetDock(identity, Dock.Top);
        Rail.Children.Add(identity);
        var footer = new StackPanel { Margin = new Thickness(12, 16, 0, 0) };
        footer.Children.Add(Label(T("Session", "Sesión"), 13, Muted));
        footer.Children.Add(Label(stage, 15, Ink, true));
        DockPanel.SetDock(footer, Dock.Bottom);
        Rail.Children.Add(footer);
        var steps = new StackPanel();
        for (int i = 0; i < labels.Length; i++)
        {
            bool active = i == current;
            var brush = active ? Accent : Muted;
            string glyph = i < current && !existing ? "check" : icons[i];
            steps.Children.Add(new Border
            {
                Background = active ? Pale : Brushes.Transparent,
                BorderThickness = new Thickness(3, 0, 0, 0), BorderBrush = active ? Accent : Brushes.Transparent,
                CornerRadius = new CornerRadius(6), Margin = new Thickness(0, 0, 0, 5), Padding = new Thickness(10, 13, 6, 13),
                Child = WithIcon(Label(labels[i], 15, brush, active), glyph, brush)
            });
        }
        Rail.Children.Add(steps);
        BuildSession();
    }

    private void BuildSession()
    {
        var stack = new StackPanel();
        void Add(string label, string value)
        {
            var field = Label(label, 13, Muted);
            field.Margin = new Thickness(0, 16, 0, 3);
            stack.Children.Add(field);
            stack.Children.Add(Label(value, 15, Ink, true));
        }
        stack.Children.Add(new Border
        {
            Child = Label(T("Session details", "Datos de sesión"), 16, Ink, true),
            BorderBrush = Line, BorderThickness = new Thickness(0, 0, 0, 1), Padding = new Thickness(0, 0, 0, 14)
        });
        if (engine.Blocker.Length != 0)
        {
            Add(T("Assessment", "Evaluación"), T("Not started", "Sin iniciar"));
            if (page == Page.Setup && engine.Setup is { } setup)
            {
                Add(T("Required runtime", "Requisito"), $"PowerShell {setup.Version}+ (7.x) x64");
                Add(T("Report viewer", "Visor de informes"), "Edge WebView2");
                Add(T("Changes", "Cambios"), T("Only with approval", "Solo con autorización"));
            }
        }
        else if (page == Page.Inspection)
        {
            Add(T("Folder", "Carpeta"), T("Default results folder", "Carpeta predeterminada"));
            Add(T("Access", "Acceso"), T("Local recovery", "Recuperación local"));
            Add(T("Assessment", "Evaluación"), T("Not started", "Sin iniciar"));
        }
        else if (existing)
        {
            Add(T("Source", "Origen"), T("Saved package", "Paquete guardado"));
            Add(T("Access", "Acceso"), T("Current Windows account", "Cuenta actual de Windows"));
        }
        else
        {
            Add(T("Connection", "Conexión"), Connection);
            Add(T("Access", "Acceso"), engine.IsDemo
                ? demoDenied ? T("Declined · simulated", "Rechazado · simulado") : T("Granted · simulated", "Permitido · simulado")
                : elevatedLaunch ? T("Administrator · limited", "Administrador · limitado")
                : T("Optional elevation", "Elevación opcional"));
            Add(T("Report language", "Idioma del informe"), ReportLocale);
            Add(T("Can open results", "Acceso a resultados"), T("Only you", "Solo tú"));
            if (page is Page.Welcome or Page.Review)
                stack.Children.Add(ActionButton("ChangeOptions", T("Change options", "Editar opciones"),
                    () => Go(Page.Options), symbol: "options", sidebar: true));
        }
        session.Child = Frame(stack, new SolidColorBrush(Color.FromRgb(251, 253, 255)), 18);
    }
}
