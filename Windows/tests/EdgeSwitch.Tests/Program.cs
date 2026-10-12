namespace EdgeSwitch.Tests;

internal static class Program
{
    // Pure/fake/sandbox checks only. No test ever launches the production writer.
    public static int Main()
    {
        try
        {
            CoreTests.Run();
            RecoveryTests.Run();
            NetworkTests.Run();
            Console.WriteLine($"PASS: {Check.Count} assertions (no production system mutation)");
            return 0;
        }
        catch (Exception ex) { Console.Error.WriteLine(ex); return 1; }
    }
}

internal static class Check
{
    public static int Count { get; private set; }
    public static void True(bool value, string message = "Expected true")
    { Count++; if (!value) throw new InvalidOperationException(message); }
    public static void Equal<T>(T expected, T actual, string message = "Values differ")
    { Count++; if (!EqualityComparer<T>.Default.Equals(expected, actual)) throw new InvalidOperationException($"{message}: expected {expected}, actual {actual}"); }
    public static void Throws<T>(Action action) where T : Exception
    {
        Count++;
        try { action(); } catch (T) { return; }
        throw new InvalidOperationException($"Expected {typeof(T).Name}");
    }
}
