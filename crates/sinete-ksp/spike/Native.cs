// P/Invoke helpers for the S0w spike. Windows x64 only: the structure offsets
// below are the 64-bit layouts of the SDK structures named next to them.
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public static class S0wNative
{
    const uint NCRYPT_KEY_STORAGE_INTERFACE = 0x00010001;
    const uint CRYPT_LOCAL = 1;
    const uint CRYPT_OVERWRITE = 1;
    const uint CRYPT_PRIORITY_BOTTOM = 0xFFFFFFFF;
    public const string KeyStorageFunction = "KEY_STORAGE";

    [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
    static extern uint BCryptRegisterProvider(string provider, uint flags, IntPtr reg);
    [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
    static extern uint BCryptUnregisterProvider(string provider);
    [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
    static extern uint BCryptAddContextFunctionProvider(uint table, string context, uint iface, string function, string provider, uint position);
    [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
    static extern uint BCryptRemoveContextFunctionProvider(uint table, string context, uint iface, string function, string provider);

    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    static extern int NCryptOpenStorageProvider(out IntPtr provider, string name, uint flags);
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    static extern int NCryptOpenKey(IntPtr provider, out IntPtr key, string name, uint legacySpec, uint flags);
    [DllImport("ncrypt.dll")]
    static extern int NCryptSignHash(IntPtr key, IntPtr padding, byte[] hash, int hashLen, byte[] sig, int sigLen, out int result, uint flags);
    [DllImport("ncrypt.dll")]
    static extern int NCryptFreeObject(IntPtr handle);
    [DllImport("ncrypt.dll")]
    static extern int NCryptEnumStorageProviders(out uint count, out IntPtr list, uint flags);
    [DllImport("ncrypt.dll")]
    static extern int NCryptFreeBuffer(IntPtr buffer);

    [DllImport("crypt32.dll", SetLastError = true)]
    static extern IntPtr CertOpenStore(IntPtr provider, uint encoding, IntPtr crypt, uint flags, [MarshalAs(UnmanagedType.LPWStr)] string para);
    [DllImport("crypt32.dll", SetLastError = true)]
    static extern bool CertCloseStore(IntPtr store, uint flags);
    [DllImport("crypt32.dll", SetLastError = true)]
    static extern bool CertAddEncodedCertificateToStore(IntPtr store, uint encoding, byte[] cert, uint len, uint disposition, out IntPtr context);
    [DllImport("crypt32.dll", SetLastError = true)]
    static extern bool CertSetCertificateContextProperty(IntPtr context, uint propId, uint flags, IntPtr data);
    [DllImport("crypt32.dll")]
    static extern bool CertFreeCertificateContext(IntPtr context);
    [DllImport("crypt32.dll", SetLastError = true)]
    static extern IntPtr CertFindChainInStore(IntPtr store, uint encoding, uint findFlags, uint findType, ref FindPara para, IntPtr prev);
    [DllImport("crypt32.dll")]
    static extern void CertFreeCertificateChain(IntPtr chain);
    [DllImport("crypt32.dll", SetLastError = true)]
    static extern bool CryptAcquireCertificatePrivateKey(IntPtr cert, uint flags, IntPtr reserved, out IntPtr key, out uint keySpec, out bool mustFree);

    [StructLayout(LayoutKind.Sequential)]
    struct FindPara
    {
        public uint cbSize;
        public IntPtr usage;
        public uint keySpec;
        public uint acquireFlags;
        public uint cIssuer;
        public IntPtr rgIssuer;
        public IntPtr callback;
        public IntPtr arg;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct KeyProvInfo
    {
        public IntPtr container;
        public IntPtr provider;
        public uint provType;
        public uint flags;
        public uint cProvParam;
        public IntPtr rgProvParam;
        public uint keySpec;
    }

    static string Hex(long v) { return "0x" + ((uint)v).ToString("X8"); }

    // CRYPT_INTERFACE_REG (24 bytes), CRYPT_IMAGE_REG (24), CRYPT_PROVIDER_REG (32).
    public static string RegisterProvider(string provider, string dll)
    {
        IntPtr fn = Marshal.StringToHGlobalUni(KeyStorageFunction);
        IntPtr fns = Marshal.AllocHGlobal(8);
        Marshal.WriteIntPtr(fns, fn);
        IntPtr iface = Marshal.AllocHGlobal(24);
        Marshal.WriteInt32(iface, 0, unchecked((int)NCRYPT_KEY_STORAGE_INTERFACE));
        Marshal.WriteInt32(iface, 4, (int)CRYPT_LOCAL);
        Marshal.WriteInt32(iface, 8, 1);
        Marshal.WriteInt32(iface, 12, 0);
        Marshal.WriteIntPtr(iface, 16, fns);
        IntPtr ifaces = Marshal.AllocHGlobal(8);
        Marshal.WriteIntPtr(ifaces, iface);
        IntPtr image = Marshal.AllocHGlobal(24);
        Marshal.WriteIntPtr(image, 0, Marshal.StringToHGlobalUni(dll));
        Marshal.WriteInt32(image, 8, 1);
        Marshal.WriteInt32(image, 12, 0);
        Marshal.WriteIntPtr(image, 16, ifaces);
        IntPtr reg = Marshal.AllocHGlobal(32);
        Marshal.WriteInt32(reg, 0, 0);
        Marshal.WriteInt32(reg, 4, 0);
        Marshal.WriteIntPtr(reg, 8, IntPtr.Zero);
        Marshal.WriteIntPtr(reg, 16, image);
        Marshal.WriteIntPtr(reg, 24, IntPtr.Zero);
        return Hex(BCryptRegisterProvider(provider, CRYPT_OVERWRITE, reg));
    }

    public static string AddContextFunction(string provider)
    {
        return Hex(BCryptAddContextFunctionProvider(CRYPT_LOCAL, null, NCRYPT_KEY_STORAGE_INTERFACE, KeyStorageFunction, provider, CRYPT_PRIORITY_BOTTOM));
    }

    public static string RemoveContextFunction(string provider)
    {
        return Hex(BCryptRemoveContextFunctionProvider(CRYPT_LOCAL, null, NCRYPT_KEY_STORAGE_INTERFACE, KeyStorageFunction, provider));
    }

    public static string UnregisterProvider(string provider)
    {
        return Hex(BCryptUnregisterProvider(provider));
    }

    public static string[] EnumProviders()
    {
        uint count;
        IntPtr list;
        int rc = NCryptEnumStorageProviders(out count, out list, 0);
        if (rc != 0) return new[] { "error " + Hex(rc) };
        var names = new List<string>();
        for (int i = 0; i < count; i++)
        {
            IntPtr name = Marshal.ReadIntPtr(list, i * 16);
            names.Add(Marshal.PtrToStringUni(name));
        }
        NCryptFreeBuffer(list);
        return names.ToArray();
    }

    public static string OpenProvider(string name, out IntPtr provider)
    {
        return Hex(NCryptOpenStorageProvider(out provider, name, 0));
    }

    public static string OpenKey(IntPtr provider, string name, out IntPtr key)
    {
        return Hex(NCryptOpenKey(provider, out key, name, 0, 0));
    }

    public static void Free(IntPtr handle) { NCryptFreeObject(handle); }

    // padding: "pkcs1" or "pss"; hash: "SHA256" and so on; salt only for pss.
    public static string Sign(IntPtr key, string padding, string hash, uint salt, byte[] digest, uint extraFlags, out byte[] signature)
    {
        signature = null;
        IntPtr info;
        uint flags;
        IntPtr name = Marshal.StringToHGlobalUni(hash);
        if (padding == "pss")
        {
            info = Marshal.AllocHGlobal(16);
            Marshal.WriteIntPtr(info, 0, name);
            Marshal.WriteInt32(info, 8, (int)salt);
            Marshal.WriteInt32(info, 12, 0);
            flags = 0x8;
        }
        else
        {
            info = Marshal.AllocHGlobal(8);
            Marshal.WriteIntPtr(info, 0, name);
            flags = 0x2;
        }
        flags |= extraFlags;
        int size;
        int rc = NCryptSignHash(key, info, digest, digest.Length, null, 0, out size, flags);
        if (rc != 0) return "size query " + Hex(rc);
        var sig = new byte[size];
        rc = NCryptSignHash(key, info, digest, digest.Length, sig, sig.Length, out size, flags);
        if (rc != 0) return "sign " + Hex(rc);
        Array.Resize(ref sig, size);
        signature = sig;
        return "ok";
    }

    // Adds the DER certificate to CurrentUser\My with CERT_KEY_PROV_INFO_PROP_ID
    // pointing at the provider (dwProvType 0).
    public static string AddCertificate(byte[] der, string provider, string container)
    {
        IntPtr store = CertOpenStore((IntPtr)10, 0, IntPtr.Zero, 0x00010000, "MY");
        if (store == IntPtr.Zero) return "open store failed " + Marshal.GetLastWin32Error();
        IntPtr ctx;
        if (!CertAddEncodedCertificateToStore(store, 1, der, (uint)der.Length, 3, out ctx))
            return "add failed " + Marshal.GetLastWin32Error();
        var info = new KeyProvInfo
        {
            container = Marshal.StringToHGlobalUni(container),
            provider = Marshal.StringToHGlobalUni(provider),
            provType = 0, flags = 0, cProvParam = 0, rgProvParam = IntPtr.Zero, keySpec = 0
        };
        IntPtr buf = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(KeyProvInfo)));
        Marshal.StructureToPtr(info, buf, false);
        bool ok = CertSetCertificateContextProperty(ctx, 2, 0, buf);
        int err = Marshal.GetLastWin32Error();
        CertFreeCertificateContext(ctx);
        CertCloseStore(store, 0);
        return ok ? "ok" : "set property failed " + err;
    }

    // Finds the certificate the way Chromium's client_cert_store_win.cc does
    // (CertFindChainInStore by issuer, client authentication usage), then
    // acquires its key the way ssl_platform_key_win.cc does (prefer NCrypt),
    // and returns the key handle and what Windows reported.
    public static string FindAndAcquire(byte[] issuerName, out IntPtr key, out string detail)
    {
        key = IntPtr.Zero;
        detail = "";
        IntPtr store = CertOpenStore((IntPtr)10, 0, IntPtr.Zero, 0x00010000, "MY");
        if (store == IntPtr.Zero) return "open store failed " + Marshal.GetLastWin32Error();
        IntPtr blobs = IntPtr.Zero;
        var para = new FindPara
        {
            cbSize = (uint)Marshal.SizeOf(typeof(FindPara)),
            usage = Marshal.StringToHGlobalAnsi("1.3.6.1.5.5.7.3.2")
        };
        if (issuerName != null)
        {
            IntPtr data = Marshal.AllocHGlobal(issuerName.Length);
            Marshal.Copy(issuerName, 0, data, issuerName.Length);
            blobs = Marshal.AllocHGlobal(16);
            Marshal.WriteInt32(blobs, 0, issuerName.Length);
            Marshal.WriteInt32(blobs, 4, 0);
            Marshal.WriteIntPtr(blobs, 8, data);
            para.cIssuer = 1;
            para.rgIssuer = blobs;
        }
        IntPtr chain = CertFindChainInStore(store, 1, 0, 1, ref para, IntPtr.Zero);
        if (chain == IntPtr.Zero)
        {
            int err = Marshal.GetLastWin32Error();
            CertCloseStore(store, 0);
            return "no chain, error " + Hex(err);
        }
        uint cChain = (uint)Marshal.ReadInt32(chain, 12);
        IntPtr simple = Marshal.ReadIntPtr(Marshal.ReadIntPtr(chain, 16), 0);
        uint cElement = (uint)Marshal.ReadInt32(simple, 12);
        IntPtr first = Marshal.ReadIntPtr(Marshal.ReadIntPtr(simple, 16), 0);
        IntPtr cert = Marshal.ReadIntPtr(first, 8);
        uint spec;
        bool mustFree;
        bool ok = CryptAcquireCertificatePrivateKey(cert, 0x00020000, IntPtr.Zero, out key, out spec, out mustFree);
        int acquireErr = Marshal.GetLastWin32Error();
        detail = "chains=" + cChain + " elements=" + cElement + " trustError=" + Hex(Marshal.ReadInt32(chain, 4))
            + " keySpec=" + Hex(spec) + " mustFree=" + mustFree;
        CertFreeCertificateChain(chain);
        CertCloseStore(store, 0);
        return ok ? "ok" : "acquire failed " + Hex(acquireErr);
    }
}
