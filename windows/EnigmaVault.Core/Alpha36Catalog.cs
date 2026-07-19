namespace EnigmaVault.Core;

public static class Alpha36Catalog
{
    public const string Version = "EnigmaVault-Alpha36-v1";

    public static readonly IReadOnlyDictionary<string, string> RotorWirings = new Dictionary<string, string>
    {
        ["I"] = "SMJLWAQD52BPHE1CIUY47Z8TNOV9FXKR36G0",
        ["II"] = "2JM6ICOKEHRZ4S8U5WN3DQVAL91BG7PFXYT0",
        ["III"] = "EWB5OQL07UZFTVYHDG2J1MP93S8AINX64RKC",
        ["IV"] = "R1EH2UP73TCIYVXNBF4AQZSD9O8GK0LWMJ65",
        ["V"] = "QKPTMYJ178NVGO4DL9FUZS52W0HBI3CAXE6R",
        ["VI"] = "96LH4PE53IR0DNAJ81UGFZBQSVX7KTOM2WYC",
        ["VII"] = "L9RU6KQC1VG07EBNWXSJZ38HTA52YFDMP4IO",
        ["VIII"] = "HSXWL35PJNZRTB4V9CF12G80IDEMAU7KO6QY",
        ["Beta"] = "QYIGO9C7RB31MV2605JD8ZLKXWTEUPF4SANH",
        ["Gamma"] = "JNRYH9WALV0U5ZXO6QEG2C81BT3PSIFDK47M"
    };

    public static readonly IReadOnlyDictionary<string, string> RotorNotches = new Dictionary<string, string>
    {
        ["I"] = "Q",
        ["II"] = "E",
        ["III"] = "V",
        ["IV"] = "J",
        ["V"] = "Z",
        ["VI"] = "ZM",
        ["VII"] = "ZM",
        ["VIII"] = "ZM",
        ["Beta"] = "",
        ["Gamma"] = ""
    };

    public static readonly IReadOnlyDictionary<string, string> ReflectorWirings = new Dictionary<string, string>
    {
        ["B"] = "VTZ7HCK3BGN85SUX94RW6YQAPOMID1E0JFL2",
        ["C"] = "U3W1EPXFNA9MTL47IZGKJDB8S5YVOC0R26QH",
        ["B-Thin"] = "8Z97BJU302Q4KFGDEIH5CYPSVMATNR6OXWL1",
        ["C-Thin"] = "TCBWKL76YRZ21IMJSXDF45EUQVO9G0NP3H8A"
    };
}