export namespace accounts {
	
	export class ImportRow {
	    index: number;
	    title: string;
	    username: string;
	    email: string;
	    url: string;
	    hasPassword: boolean;
	    hasTotp: boolean;
	    status: string;
	
	    static createFrom(source: any = {}) {
	        return new ImportRow(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.index = source["index"];
	        this.title = source["title"];
	        this.username = source["username"];
	        this.email = source["email"];
	        this.url = source["url"];
	        this.hasPassword = source["hasPassword"];
	        this.hasTotp = source["hasTotp"];
	        this.status = source["status"];
	    }
	}
	export class ImportPreview {
	    format: string;
	    rows: ImportRow[];
	    skipped: string[];
	
	    static createFrom(source: any = {}) {
	        return new ImportPreview(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.format = source["format"];
	        this.rows = this.convertValues(source["rows"], ImportRow);
	        this.skipped = source["skipped"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	
	export class ImportSummary {
	    added: number;
	    merged: number;
	    duplicate: number;
	    left: number;
	
	    static createFrom(source: any = {}) {
	        return new ImportSummary(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.added = source["added"];
	        this.merged = source["merged"];
	        this.duplicate = source["duplicate"];
	        this.left = source["left"];
	    }
	}
	export class View {
	    id: number;
	    title: string;
	    username: string;
	    email: string;
	    folder: string;
	    urls: string[];
	    hasPassword: boolean;
	    hasNotes: boolean;
	    fields: number;
	    hasTotp: boolean;
	    code: string;
	    remaining: number;
	    period: number;
	    updated: number;
	
	    static createFrom(source: any = {}) {
	        return new View(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.title = source["title"];
	        this.username = source["username"];
	        this.email = source["email"];
	        this.folder = source["folder"];
	        this.urls = source["urls"];
	        this.hasPassword = source["hasPassword"];
	        this.hasNotes = source["hasNotes"];
	        this.fields = source["fields"];
	        this.hasTotp = source["hasTotp"];
	        this.code = source["code"];
	        this.remaining = source["remaining"];
	        this.period = source["period"];
	        this.updated = source["updated"];
	    }
	}

}

export namespace app {
	
	export class AgentStatus {
	    running: boolean;
	    socket: string;
	    configPath: string;
	    configInstalled: boolean;
	
	    static createFrom(source: any = {}) {
	        return new AgentStatus(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.running = source["running"];
	        this.socket = source["socket"];
	        this.configPath = source["configPath"];
	        this.configInstalled = source["configInstalled"];
	    }
	}
	export class AutoBackupInfo {
	    enabled: boolean;
	    folder: string;
	    keep: number;
	    last: string;
	    next: string;
	    files: number;
	    server: string;
	    serverName: string;
	    serverLast: string;
	    serverError: string;
	
	    static createFrom(source: any = {}) {
	        return new AutoBackupInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.enabled = source["enabled"];
	        this.folder = source["folder"];
	        this.keep = source["keep"];
	        this.last = source["last"];
	        this.next = source["next"];
	        this.files = source["files"];
	        this.server = source["server"];
	        this.serverName = source["serverName"];
	        this.serverLast = source["serverLast"];
	        this.serverError = source["serverError"];
	    }
	}
	export class BackupEntry {
	    index: number;
	    kind: string;
	    label: string;
	    bytes: number;
	
	    static createFrom(source: any = {}) {
	        return new BackupEntry(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.index = source["index"];
	        this.kind = source["kind"];
	        this.label = source["label"];
	        this.bytes = source["bytes"];
	    }
	}
	export class BackupOutline {
	    created: string;
	    chip: string;
	    deviceId: string;
	    bytes: number;
	    passkeys: boolean;
	    slots: number;
	    fileName: string;
	    decrypted: boolean;
	    entryCount: number;
	    contentSize: number;
	
	    static createFrom(source: any = {}) {
	        return new BackupOutline(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.created = source["created"];
	        this.chip = source["chip"];
	        this.deviceId = source["deviceId"];
	        this.bytes = source["bytes"];
	        this.passkeys = source["passkeys"];
	        this.slots = source["slots"];
	        this.fileName = source["fileName"];
	        this.decrypted = source["decrypted"];
	        this.entryCount = source["entryCount"];
	        this.contentSize = source["contentSize"];
	    }
	}
	export class ChipInfo {
	    chip: string;
	    mac: string;
	    flashMb: number;
	    flashId: string;
	    securityInfoAvailable: boolean;
	    secureBoot: boolean;
	    flashEncrypted: boolean;
	    secureDownload: boolean;
	    chipKey: boolean;
	    blocked: string;
	
	    static createFrom(source: any = {}) {
	        return new ChipInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.chip = source["chip"];
	        this.mac = source["mac"];
	        this.flashMb = source["flashMb"];
	        this.flashId = source["flashId"];
	        this.securityInfoAvailable = source["securityInfoAvailable"];
	        this.secureBoot = source["secureBoot"];
	        this.flashEncrypted = source["flashEncrypted"];
	        this.secureDownload = source["secureDownload"];
	        this.chipKey = source["chipKey"];
	        this.blocked = source["blocked"];
	    }
	}
	export class CodeSigningKey {
	    id: number;
	    label: string;
	    algName: string;
	    subject: string;
	    issuer: string;
	    until: string;
	    selfSigned: boolean;
	    problem: string;
	
	    static createFrom(source: any = {}) {
	        return new CodeSigningKey(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.label = source["label"];
	        this.algName = source["algName"];
	        this.subject = source["subject"];
	        this.issuer = source["issuer"];
	        this.until = source["until"];
	        this.selfSigned = source["selfSigned"];
	        this.problem = source["problem"];
	    }
	}
	export class DragResult {
	    inside: boolean;
	    copy: boolean;
	    done: boolean;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new DragResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.inside = source["inside"];
	        this.copy = source["copy"];
	        this.done = source["done"];
	        this.error = source["error"];
	    }
	}
	export class ESPOptions {
	    port: string;
	    reset: string;
	    baud: number;
	
	    static createFrom(source: any = {}) {
	        return new ESPOptions(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.port = source["port"];
	        this.reset = source["reset"];
	        this.baud = source["baud"];
	    }
	}
	export class ExtensionBrowser {
	    id: string;
	    name: string;
	    found: boolean;
	
	    static createFrom(source: any = {}) {
	        return new ExtensionBrowser(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.found = source["found"];
	    }
	}
	export class ExtensionInstall {
	    steps: string[];
	    folder: string;
	
	    static createFrom(source: any = {}) {
	        return new ExtensionInstall(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.steps = source["steps"];
	        this.folder = source["folder"];
	    }
	}
	export class FileDone {
	    path: string;
	    out: string;
	    error: string;
	    kept: string;
	
	    static createFrom(source: any = {}) {
	        return new FileDone(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.path = source["path"];
	        this.out = source["out"];
	        this.error = source["error"];
	        this.kept = source["kept"];
	    }
	}
	export class FileToSeal {
	    path: string;
	    name: string;
	    folder: boolean;
	    size: number;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new FileToSeal(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.path = source["path"];
	        this.name = source["name"];
	        this.folder = source["folder"];
	        this.size = source["size"];
	        this.error = source["error"];
	    }
	}
	export class FirmwareKey {
	    id: number;
	    label: string;
	    digest: string;
	
	    static createFrom(source: any = {}) {
	        return new FirmwareKey(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.label = source["label"];
	        this.digest = source["digest"];
	    }
	}
	export class FirmwareRelease {
	    firmware: string;
	    chip: string;
	    version: string;
	    built: string;
	    size: number;
	    release: string;
	    ota: boolean;
	    bootable: boolean;
	
	    static createFrom(source: any = {}) {
	        return new FirmwareRelease(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.firmware = source["firmware"];
	        this.chip = source["chip"];
	        this.version = source["version"];
	        this.built = source["built"];
	        this.size = source["size"];
	        this.release = source["release"];
	        this.ota = source["ota"];
	        this.bootable = source["bootable"];
	    }
	}
	export class FlashRequest {
	    port: string;
	    reset: string;
	    baud: number;
	    firmware: string;
	    file: string;
	    keepData: boolean;
	
	    static createFrom(source: any = {}) {
	        return new FlashRequest(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.port = source["port"];
	        this.reset = source["reset"];
	        this.baud = source["baud"];
	        this.firmware = source["firmware"];
	        this.file = source["file"];
	        this.keepData = source["keepData"];
	    }
	}
	export class HardenView {
	    label: string;
	    chip: string;
	    version: string;
	    usb: boolean;
	    chipKey: boolean;
	    secureBoot: boolean;
	    step: string;
	    reason: string;
	
	    static createFrom(source: any = {}) {
	        return new HardenView(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.label = source["label"];
	        this.chip = source["chip"];
	        this.version = source["version"];
	        this.usb = source["usb"];
	        this.chipKey = source["chipKey"];
	        this.secureBoot = source["secureBoot"];
	        this.step = source["step"];
	        this.reason = source["reason"];
	    }
	}
	export class LogEntry {
	    time: string;
	    level: string;
	    msg: string;
	
	    static createFrom(source: any = {}) {
	        return new LogEntry(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.time = source["time"];
	        this.level = source["level"];
	        this.msg = source["msg"];
	    }
	}
	export class MirrorBoard {
	    id: string;
	    label: string;
	    connected: boolean;
	    unlocked: boolean;
	    rev: number;
	    passkeyRev: number;
	    passkey: boolean;
	    firmware: string;
	    transport: string;
	    hash: string;
	
	    static createFrom(source: any = {}) {
	        return new MirrorBoard(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.label = source["label"];
	        this.connected = source["connected"];
	        this.unlocked = source["unlocked"];
	        this.rev = source["rev"];
	        this.passkeyRev = source["passkeyRev"];
	        this.passkey = source["passkey"];
	        this.firmware = source["firmware"];
	        this.transport = source["transport"];
	        this.hash = source["hash"];
	    }
	}
	export class MirrorConfig {
	    main: string;
	    backup: string;
	    rev: number;
	    passkeyRev: number;
	    hash: string;
	    passkeysPending: boolean;
	    passkeyFrom: string;
	    lastSync: string;
	    slots: slots.SyncState;
	    conflict?: string;
	
	    static createFrom(source: any = {}) {
	        return new MirrorConfig(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.main = source["main"];
	        this.backup = source["backup"];
	        this.rev = source["rev"];
	        this.passkeyRev = source["passkeyRev"];
	        this.hash = source["hash"];
	        this.passkeysPending = source["passkeysPending"];
	        this.passkeyFrom = source["passkeyFrom"];
	        this.lastSync = source["lastSync"];
	        this.slots = this.convertValues(source["slots"], slots.SyncState);
	        this.conflict = source["conflict"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class MirrorStatus {
	    configured: boolean;
	    main: MirrorBoard;
	    backup: MirrorBoard;
	    state: string;
	    message: string;
	    lastSync: string;
	    error: string;
	    note: string;
	
	    static createFrom(source: any = {}) {
	        return new MirrorStatus(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.configured = source["configured"];
	        this.main = this.convertValues(source["main"], MirrorBoard);
	        this.backup = this.convertValues(source["backup"], MirrorBoard);
	        this.state = source["state"];
	        this.message = source["message"];
	        this.lastSync = source["lastSync"];
	        this.error = source["error"];
	        this.note = source["note"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class Received {
	    path: string;
	    from: string;
	    known: boolean;
	    name: string;
	    size: number;
	    folder: boolean;
	    text: string;
	    saveIn: string;
	    modified: number;
	
	    static createFrom(source: any = {}) {
	        return new Received(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.path = source["path"];
	        this.from = source["from"];
	        this.known = source["known"];
	        this.name = source["name"];
	        this.size = source["size"];
	        this.folder = source["folder"];
	        this.text = source["text"];
	        this.saveIn = source["saveIn"];
	        this.modified = source["modified"];
	    }
	}
	export class ReceiveCode {
	    id: string;
	    name: string;
	    code: string;
	    check: string;
	    board: string;
	    made: number;
	    used: number;
	
	    static createFrom(source: any = {}) {
	        return new ReceiveCode(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.code = source["code"];
	        this.check = source["check"];
	        this.board = source["board"];
	        this.made = source["made"];
	        this.used = source["used"];
	    }
	}
	export class SendTo {
	    check: string;
	    own: boolean;
	
	    static createFrom(source: any = {}) {
	        return new SendTo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.check = source["check"];
	        this.own = source["own"];
	    }
	}
	export class OpenedFile {
	    received?: Received;
	    folder: boolean;
	    file: sealfile.Opened;
	
	    static createFrom(source: any = {}) {
	        return new OpenedFile(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.received = this.convertValues(source["received"], Received);
	        this.folder = source["folder"];
	        this.file = this.convertValues(source["file"], sealfile.Opened);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class PamView {
	    os: string;
	    supported: boolean;
	    tool: boolean;
	    toolPath: string;
	    user: string;
	    keysFile: string;
	    registered: number;
	    install: string;
	    pamFile: string;
	    pamLine: string;
	    loginFile: string;
	    note: string;
	    terminal: string;
	
	    static createFrom(source: any = {}) {
	        return new PamView(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.os = source["os"];
	        this.supported = source["supported"];
	        this.tool = source["tool"];
	        this.toolPath = source["toolPath"];
	        this.user = source["user"];
	        this.keysFile = source["keysFile"];
	        this.registered = source["registered"];
	        this.install = source["install"];
	        this.pamFile = source["pamFile"];
	        this.pamLine = source["pamLine"];
	        this.loginFile = source["loginFile"];
	        this.note = source["note"];
	        this.terminal = source["terminal"];
	    }
	}
	export class PasskeyDeviceInfo {
	    port: string;
	    status: passkey.Status;
	    error?: string;
	
	    static createFrom(source: any = {}) {
	        return new PasskeyDeviceInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.port = source["port"];
	        this.status = this.convertValues(source["status"], passkey.Status);
	        this.error = source["error"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class PendingFiles {
	    encrypt: string[];
	    decrypt: string[];
	    open: string[];
	
	    static createFrom(source: any = {}) {
	        return new PendingFiles(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.encrypt = source["encrypt"];
	        this.decrypt = source["decrypt"];
	        this.open = source["open"];
	    }
	}
	export class QuickUnlockInfo {
	    available: boolean;
	    name: string;
	    enabled: boolean;
	    saved: boolean;
	    kept: number;
	    held: boolean;
	
	    static createFrom(source: any = {}) {
	        return new QuickUnlockInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.available = source["available"];
	        this.name = source["name"];
	        this.enabled = source["enabled"];
	        this.saved = source["saved"];
	        this.kept = source["kept"];
	        this.held = source["held"];
	    }
	}
	export class RSAKeyFile {
	    name: string;
	    needsPassphrase: boolean;
	    private: boolean;
	    bits: number;
	    algName: string;
	    hasCert: boolean;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new RSAKeyFile(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.needsPassphrase = source["needsPassphrase"];
	        this.private = source["private"];
	        this.bits = source["bits"];
	        this.algName = source["algName"];
	        this.hasCert = source["hasCert"];
	        this.error = source["error"];
	    }
	}
	export class RSAKeyView {
	    id: number;
	    label: string;
	    alg: string;
	    algName: string;
	    bits: number;
	    private: boolean;
	    origin: string;
	    fingerprint: string;
	    pem: string;
	    openssh: string;
	    cert?: certs.View;
	    usage: espcrypt.Usage;
	    ssh: boolean;
	
	    static createFrom(source: any = {}) {
	        return new RSAKeyView(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.label = source["label"];
	        this.alg = source["alg"];
	        this.algName = source["algName"];
	        this.bits = source["bits"];
	        this.private = source["private"];
	        this.origin = source["origin"];
	        this.fingerprint = source["fingerprint"];
	        this.pem = source["pem"];
	        this.openssh = source["openssh"];
	        this.cert = this.convertValues(source["cert"], certs.View);
	        this.usage = this.convertValues(source["usage"], espcrypt.Usage);
	        this.ssh = source["ssh"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class RestoreBudget {
	    bytes: number;
	    maxEntries: number;
	    passkeys: boolean;
	    slots: boolean;
	    chip: string;
	    reason: string;
	    hasPass: boolean;
	    noPass: boolean;
	
	    static createFrom(source: any = {}) {
	        return new RestoreBudget(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.bytes = source["bytes"];
	        this.maxEntries = source["maxEntries"];
	        this.passkeys = source["passkeys"];
	        this.slots = source["slots"];
	        this.chip = source["chip"];
	        this.reason = source["reason"];
	        this.hasPass = source["hasPass"];
	        this.noPass = source["noPass"];
	    }
	}
	export class RestoreChoice {
	    deviceId: string;
	    entries: number[];
	    passkeys: boolean;
	    slots: boolean;
	    targetPass: string;
	
	    static createFrom(source: any = {}) {
	        return new RestoreChoice(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.deviceId = source["deviceId"];
	        this.entries = source["entries"];
	        this.passkeys = source["passkeys"];
	        this.slots = source["slots"];
	        this.targetPass = source["targetPass"];
	    }
	}
	export class SSHCertView {
	    certificate: string;
	    summary: string;
	    trustServer: string;
	    trustClient: string;
	
	    static createFrom(source: any = {}) {
	        return new SSHCertView(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.certificate = source["certificate"];
	        this.summary = source["summary"];
	        this.trustServer = source["trustServer"];
	        this.trustClient = source["trustClient"];
	    }
	}
	export class SSHKeyView {
	    id: number;
	    label: string;
	    type: string;
	    fingerprint: string;
	    authorized: string;
	    deviceId: string;
	    deviceLabel: string;
	    usage: espcrypt.Usage;
	    kind: string;
	    alg: string;
	    bits: number;
	    hardware: boolean;
	
	    static createFrom(source: any = {}) {
	        return new SSHKeyView(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.label = source["label"];
	        this.type = source["type"];
	        this.fingerprint = source["fingerprint"];
	        this.authorized = source["authorized"];
	        this.deviceId = source["deviceId"];
	        this.deviceLabel = source["deviceLabel"];
	        this.usage = this.convertValues(source["usage"], espcrypt.Usage);
	        this.kind = source["kind"];
	        this.alg = source["alg"];
	        this.bits = source["bits"];
	        this.hardware = source["hardware"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class SSHTypeView {
	    alg: string;
	    bits: number;
	    label: string;
	    note: string;
	    hardware: boolean;
	    available: boolean;
	
	    static createFrom(source: any = {}) {
	        return new SSHTypeView(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.alg = source["alg"];
	        this.bits = source["bits"];
	        this.label = source["label"];
	        this.note = source["note"];
	        this.hardware = source["hardware"];
	        this.available = source["available"];
	    }
	}
	export class SealedFile {
	    path: string;
	    name: string;
	    folder?: boolean;
	    size: number;
	    key: string;
	    added: number;
	    missing: boolean;
	    board: string;
	    open?: sealfile.Opened;
	
	    static createFrom(source: any = {}) {
	        return new SealedFile(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.path = source["path"];
	        this.name = source["name"];
	        this.folder = source["folder"];
	        this.size = source["size"];
	        this.key = source["key"];
	        this.added = source["added"];
	        this.missing = source["missing"];
	        this.board = source["board"];
	        this.open = this.convertValues(source["open"], sealfile.Opened);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class ServerBackup {
	    server: string;
	    file: string;
	    made: number;
	    at: string;
	
	    static createFrom(source: any = {}) {
	        return new ServerBackup(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.server = source["server"];
	        this.file = source["file"];
	        this.made = source["made"];
	        this.at = source["at"];
	    }
	}
	export class ServerProbe {
	    request: server.SetupRequest;
	    fingerprint: string;
	    known: string;
	    note: string;
	
	    static createFrom(source: any = {}) {
	        return new ServerProbe(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.request = this.convertValues(source["request"], server.SetupRequest);
	        this.fingerprint = source["fingerprint"];
	        this.known = source["known"];
	        this.note = source["note"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class ServerVaultList {
	    folders: server.VaultInfo[];
	    containers: server.DriveView[];
	
	    static createFrom(source: any = {}) {
	        return new ServerVaultList(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.folders = this.convertValues(source["folders"], server.VaultInfo);
	        this.containers = this.convertValues(source["containers"], server.DriveView);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class WirelessPairing {
	    kid: string;
	    key: string;
	    id: string;
	    name: string;
	    chip: string;
	    lastIp?: string;
	    wifi: boolean;
	
	    static createFrom(source: any = {}) {
	        return new WirelessPairing(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.kid = source["kid"];
	        this.key = source["key"];
	        this.id = source["id"];
	        this.name = source["name"];
	        this.chip = source["chip"];
	        this.lastIp = source["lastIp"];
	        this.wifi = source["wifi"];
	    }
	}
	export class Settings {
	    stayUnlocked: boolean;
	    noBrowserExtension: boolean;
	    confirmSign: boolean;
	    agentAutostart: boolean;
	    autoConnect: boolean;
	    lastReader: string;
	    activeVaultDevice: string;
	    mountBase: string;
	    vaults?: vault.Vault[];
	    lockOnRemove: boolean;
	    openAfterUnlock: boolean;
	    notifyOnConnect: boolean;
	    runInBackground: boolean;
	    noStartAtLogin: boolean;
	    noQuickUnlock: boolean;
	    noAutoUpdate: boolean;
	    noFileMenu: boolean;
	    language: string;
	    lockOnScreenLock: boolean;
	    lockOnSleep: boolean;
	    lockAfterMinutes: number;
	    mirror: MirrorConfig;
	    sshKeys?: Record<string, Array<espcrypt.SSHKeyRecord>>;
	    wireless?: Record<string, WirelessPairing>;
	    backups?: Record<string, string>;
	    autoBackup: boolean;
	    backupFolder: string;
	    backupKeep: number;
	    backupServer?: string;
	    backupServerName?: string;
	    serverBackups?: Record<string, ServerBackup>;
	
	    static createFrom(source: any = {}) {
	        return new Settings(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.stayUnlocked = source["stayUnlocked"];
	        this.noBrowserExtension = source["noBrowserExtension"];
	        this.confirmSign = source["confirmSign"];
	        this.agentAutostart = source["agentAutostart"];
	        this.autoConnect = source["autoConnect"];
	        this.lastReader = source["lastReader"];
	        this.activeVaultDevice = source["activeVaultDevice"];
	        this.mountBase = source["mountBase"];
	        this.vaults = this.convertValues(source["vaults"], vault.Vault);
	        this.lockOnRemove = source["lockOnRemove"];
	        this.openAfterUnlock = source["openAfterUnlock"];
	        this.notifyOnConnect = source["notifyOnConnect"];
	        this.runInBackground = source["runInBackground"];
	        this.noStartAtLogin = source["noStartAtLogin"];
	        this.noQuickUnlock = source["noQuickUnlock"];
	        this.noAutoUpdate = source["noAutoUpdate"];
	        this.noFileMenu = source["noFileMenu"];
	        this.language = source["language"];
	        this.lockOnScreenLock = source["lockOnScreenLock"];
	        this.lockOnSleep = source["lockOnSleep"];
	        this.lockAfterMinutes = source["lockAfterMinutes"];
	        this.mirror = this.convertValues(source["mirror"], MirrorConfig);
	        this.sshKeys = this.convertValues(source["sshKeys"], Array<espcrypt.SSHKeyRecord>, true);
	        this.wireless = this.convertValues(source["wireless"], WirelessPairing, true);
	        this.backups = source["backups"];
	        this.autoBackup = source["autoBackup"];
	        this.backupFolder = source["backupFolder"];
	        this.backupKeep = source["backupKeep"];
	        this.backupServer = source["backupServer"];
	        this.backupServerName = source["backupServerName"];
	        this.serverBackups = this.convertValues(source["serverBackups"], ServerBackup, true);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class SignedFile {
	    name: string;
	    path: string;
	    ok: boolean;
	    message: string;
	    timestamped: boolean;
	    replaced: boolean;
	
	    static createFrom(source: any = {}) {
	        return new SignedFile(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.path = source["path"];
	        this.ok = source["ok"];
	        this.message = source["message"];
	        this.timestamped = source["timestamped"];
	        this.replaced = source["replaced"];
	    }
	}
	export class StaticKey {
	    id: number;
	    label: string;
	    size: number;
	    value: string;
	    usage: espcrypt.Usage;
	
	    static createFrom(source: any = {}) {
	        return new StaticKey(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.label = source["label"];
	        this.size = source["size"];
	        this.value = source["value"];
	        this.usage = this.convertValues(source["usage"], espcrypt.Usage);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class Status {
	    connected: boolean;
	    deviceType: string;
	    firmware: string;
	    secureBoot: boolean;
	    flashEncrypted: boolean;
	    secureDownload: boolean;
	    jtagDisabled: boolean;
	    chipKey: string;
	    chipKeyNote: string;
	    vaultStorageReady: boolean;
	    port: string;
	    serial: string;
	    pin: espcrypt.PinStatus;
	    pinCached: boolean;
	    agent: AgentStatus;
	    revision: number;
	    containerHash: string;
	    passkey: boolean;
	    ssh: boolean;
	    rsaKeys: boolean;
	    accounts: boolean;
	    slots: boolean;
	    rsaExport: boolean;
	    keyTypes: string[];
	    certificates: boolean;
	    dangerConfirm: boolean;
	    usage: boolean;
	    passkeyRename: boolean;
	    boardOptions: boolean;
	    factoryReset: boolean;
	    send: boolean;
	    pss: boolean;
	    noPassphrase: boolean;
	    skipConfirm: boolean;
	    sshKeyTypes: string[];
	    storage: espcrypt.Storage;
	    firmwareVersion: string;
	    firmwareBuilt: string;
	    transport: string;
	    trigger?: espcrypt.TriggerStatus;
	
	    static createFrom(source: any = {}) {
	        return new Status(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.connected = source["connected"];
	        this.deviceType = source["deviceType"];
	        this.firmware = source["firmware"];
	        this.secureBoot = source["secureBoot"];
	        this.flashEncrypted = source["flashEncrypted"];
	        this.secureDownload = source["secureDownload"];
	        this.jtagDisabled = source["jtagDisabled"];
	        this.chipKey = source["chipKey"];
	        this.chipKeyNote = source["chipKeyNote"];
	        this.vaultStorageReady = source["vaultStorageReady"];
	        this.port = source["port"];
	        this.serial = source["serial"];
	        this.pin = this.convertValues(source["pin"], espcrypt.PinStatus);
	        this.pinCached = source["pinCached"];
	        this.agent = this.convertValues(source["agent"], AgentStatus);
	        this.revision = source["revision"];
	        this.containerHash = source["containerHash"];
	        this.passkey = source["passkey"];
	        this.ssh = source["ssh"];
	        this.rsaKeys = source["rsaKeys"];
	        this.accounts = source["accounts"];
	        this.slots = source["slots"];
	        this.rsaExport = source["rsaExport"];
	        this.keyTypes = source["keyTypes"];
	        this.certificates = source["certificates"];
	        this.dangerConfirm = source["dangerConfirm"];
	        this.usage = source["usage"];
	        this.passkeyRename = source["passkeyRename"];
	        this.boardOptions = source["boardOptions"];
	        this.factoryReset = source["factoryReset"];
	        this.send = source["send"];
	        this.pss = source["pss"];
	        this.noPassphrase = source["noPassphrase"];
	        this.skipConfirm = source["skipConfirm"];
	        this.sshKeyTypes = source["sshKeyTypes"];
	        this.storage = this.convertValues(source["storage"], espcrypt.Storage);
	        this.firmwareVersion = source["firmwareVersion"];
	        this.firmwareBuilt = source["firmwareBuilt"];
	        this.transport = source["transport"];
	        this.trigger = this.convertValues(source["trigger"], espcrypt.TriggerStatus);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class TOTPImportItem {
	    label: string;
	    secret: string;
	    algorithm: string;
	    digits: number;
	    period: number;
	
	    static createFrom(source: any = {}) {
	        return new TOTPImportItem(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.label = source["label"];
	        this.secret = source["secret"];
	        this.algorithm = source["algorithm"];
	        this.digits = source["digits"];
	        this.period = source["period"];
	    }
	}
	export class TOTPSlot {
	    id: number;
	    label: string;
	    kind: string;
	    code: string;
	    remaining: number;
	    algorithm: string;
	    digits: number;
	    period: number;
	    length: number;
	    enter: boolean;
	    bootPresses: number;
	    bootHoldMs: number;
	
	    static createFrom(source: any = {}) {
	        return new TOTPSlot(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.label = source["label"];
	        this.kind = source["kind"];
	        this.code = source["code"];
	        this.remaining = source["remaining"];
	        this.algorithm = source["algorithm"];
	        this.digits = source["digits"];
	        this.period = source["period"];
	        this.length = source["length"];
	        this.enter = source["enter"];
	        this.bootPresses = source["bootPresses"];
	        this.bootHoldMs = source["bootHoldMs"];
	    }
	}
	export class UpdateInfo {
	    current: string;
	    latest: string;
	    available: boolean;
	    notes: string;
	    url: string;
	    asset: string;
	
	    static createFrom(source: any = {}) {
	        return new UpdateInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.current = source["current"];
	        this.latest = source["latest"];
	        this.available = source["available"];
	        this.notes = source["notes"];
	        this.url = source["url"];
	        this.asset = source["asset"];
	    }
	}
	export class VMKeyfile {
	    fid: string;
	    machine: string;
	
	    static createFrom(source: any = {}) {
	        return new VMKeyfile(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.fid = source["fid"];
	        this.machine = source["machine"];
	    }
	}
	export class VMOverview {
	    qemu: vmachine.Info;
	    machines: vmachine.Status[];
	    distros: vmachine.Distro[];
	    pci: vmachine.PCIDevice[];
	    hostOs: string;
	    cpus: number;
	    freeGb: number;
	    memoryMb: number;
	
	    static createFrom(source: any = {}) {
	        return new VMOverview(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.qemu = this.convertValues(source["qemu"], vmachine.Info);
	        this.machines = this.convertValues(source["machines"], vmachine.Status);
	        this.distros = this.convertValues(source["distros"], vmachine.Distro);
	        this.pci = this.convertValues(source["pci"], vmachine.PCIDevice);
	        this.hostOs = source["hostOs"];
	        this.cpus = source["cpus"];
	        this.freeGb = source["freeGb"];
	        this.memoryMb = source["memoryMb"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class VaultDeviceInfo {
	    id: string;
	    label: string;
	    port: string;
	    chip: string;
	    firmware: string;
	    serial: string;
	    active: boolean;
	    unlocked: boolean;
	    key: string;
	    transport: string;
	    mirrorRole?: string;
	
	    static createFrom(source: any = {}) {
	        return new VaultDeviceInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.label = source["label"];
	        this.port = source["port"];
	        this.chip = source["chip"];
	        this.firmware = source["firmware"];
	        this.serial = source["serial"];
	        this.active = source["active"];
	        this.unlocked = source["unlocked"];
	        this.key = source["key"];
	        this.transport = source["transport"];
	        this.mirrorRole = source["mirrorRole"];
	    }
	}
	export class WirelessConfig {
	    features: Record<string, boolean>;
	    ssid?: string;
	    password?: string;
	    newName: boolean;
	
	    static createFrom(source: any = {}) {
	        return new WirelessConfig(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.features = source["features"];
	        this.ssid = source["ssid"];
	        this.password = source["password"];
	        this.newName = source["newName"];
	    }
	}
	export class WirelessInfo {
	    deviceId: string;
	    label: string;
	    transport: string;
	    supported: boolean;
	    radio?: espcrypt.RadioStatus;
	    paired: boolean;
	    pairedAs: string;
	    name: string;
	    lastCrash: string;
	
	    static createFrom(source: any = {}) {
	        return new WirelessInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.deviceId = source["deviceId"];
	        this.label = source["label"];
	        this.transport = source["transport"];
	        this.supported = source["supported"];
	        this.radio = this.convertValues(source["radio"], espcrypt.RadioStatus);
	        this.paired = source["paired"];
	        this.pairedAs = source["pairedAs"];
	        this.name = source["name"];
	        this.lastCrash = source["lastCrash"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	
	export class WirelessSearch {
	    wifi: boolean;
	    connecting: string;
	    next: number;
	    waiting: string[];
	    paired: number;
	    problem: string;
	
	    static createFrom(source: any = {}) {
	        return new WirelessSearch(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.wifi = source["wifi"];
	        this.connecting = source["connecting"];
	        this.next = source["next"];
	        this.waiting = source["waiting"];
	        this.paired = source["paired"];
	        this.problem = source["problem"];
	    }
	}

}

export namespace certs {
	
	export class Check {
	    valid: boolean;
	    subject: string;
	    chain: string[];
	    problem: string;
	
	    static createFrom(source: any = {}) {
	        return new Check(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.valid = source["valid"];
	        this.subject = source["subject"];
	        this.chain = source["chain"];
	        this.problem = source["problem"];
	    }
	}
	export class Request {
	    commonName: string;
	    organization: string;
	    unit: string;
	    country: string;
	    province: string;
	    locality: string;
	    dns: string;
	    ips: string;
	    emails: string;
	    days: number;
	    ca: boolean;
	    usage: string;
	
	    static createFrom(source: any = {}) {
	        return new Request(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.commonName = source["commonName"];
	        this.organization = source["organization"];
	        this.unit = source["unit"];
	        this.country = source["country"];
	        this.province = source["province"];
	        this.locality = source["locality"];
	        this.dns = source["dns"];
	        this.ips = source["ips"];
	        this.emails = source["emails"];
	        this.days = source["days"];
	        this.ca = source["ca"];
	        this.usage = source["usage"];
	    }
	}
	export class View {
	    commonName: string;
	    subject: string;
	    issuer: string;
	    serial: string;
	    notBefore: string;
	    notAfter: string;
	    daysLeft: number;
	    expired: boolean;
	    selfSigned: boolean;
	    isCA: boolean;
	    names: string[];
	    usage: string[];
	    sigAlg: string;
	    fingerprint: string;
	    pem: string;
	
	    static createFrom(source: any = {}) {
	        return new View(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.commonName = source["commonName"];
	        this.subject = source["subject"];
	        this.issuer = source["issuer"];
	        this.serial = source["serial"];
	        this.notBefore = source["notBefore"];
	        this.notAfter = source["notAfter"];
	        this.daysLeft = source["daysLeft"];
	        this.expired = source["expired"];
	        this.selfSigned = source["selfSigned"];
	        this.isCA = source["isCA"];
	        this.names = source["names"];
	        this.usage = source["usage"];
	        this.sigAlg = source["sigAlg"];
	        this.fingerprint = source["fingerprint"];
	        this.pem = source["pem"];
	    }
	}

}

export namespace esp {
	
	export class PortInfo {
	    name: string;
	    vid: string;
	    pid: string;
	    serial: string;
	    product: string;
	    kind: string;
	    likely: boolean;
	    usbJtag: boolean;
	    passkey: boolean;
	    vault: boolean;
	    known: boolean;
	
	    static createFrom(source: any = {}) {
	        return new PortInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.vid = source["vid"];
	        this.pid = source["pid"];
	        this.serial = source["serial"];
	        this.product = source["product"];
	        this.kind = source["kind"];
	        this.likely = source["likely"];
	        this.usbJtag = source["usbJtag"];
	        this.passkey = source["passkey"];
	        this.vault = source["vault"];
	        this.known = source["known"];
	    }
	}

}

export namespace espcrypt {
	
	export class Usage {
	    uses: number;
	    lastUsed: number;
	    lastVia: string;
	
	    static createFrom(source: any = {}) {
	        return new Usage(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.uses = source["uses"];
	        this.lastUsed = source["lastUsed"];
	        this.lastVia = source["lastVia"];
	    }
	}
	export class DataObject {
	    id: number;
	    fid: string;
	    label: string;
	    app: string;
	    private: boolean;
	    size: number;
	    usage: Usage;
	
	    static createFrom(source: any = {}) {
	        return new DataObject(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.fid = source["fid"];
	        this.label = source["label"];
	        this.app = source["app"];
	        this.private = source["private"];
	        this.size = source["size"];
	        this.usage = this.convertValues(source["usage"], Usage);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class LEDSettings {
	    adjustable: boolean;
	    switchable: boolean;
	    default: number;
	    brightness: Record<string, number>;
	    colors?: Record<string, string>;
	
	    static createFrom(source: any = {}) {
	        return new LEDSettings(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.adjustable = source["adjustable"];
	        this.switchable = source["switchable"];
	        this.default = source["default"];
	        this.brightness = source["brightness"];
	        this.colors = source["colors"];
	    }
	}
	export class PinStatus {
	    verified: boolean;
	    retries: number;
	    blocked: boolean;
	    notInitialized: boolean;
	    text: string;
	
	    static createFrom(source: any = {}) {
	        return new PinStatus(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.verified = source["verified"];
	        this.retries = source["retries"];
	        this.blocked = source["blocked"];
	        this.notInitialized = source["notInitialized"];
	        this.text = source["text"];
	    }
	}
	export class RadioClient {
	    kid: string;
	    label: string;
	
	    static createFrom(source: any = {}) {
	        return new RadioClient(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.kid = source["kid"];
	        this.label = source["label"];
	    }
	}
	export class RadioStatus {
	    supported: boolean;
	    name: string;
	    features: Record<string, boolean>;
	    ssid: string;
	    wifiConnected: boolean;
	    ip: string;
	    port: number;
	    wifiActive: boolean;
	    passkeySupported: boolean;
	    rssi: number;
	    txPower: number;
	    safeMode: boolean;
	    tooWarm: boolean;
	    clients?: RadioClient[];
	
	    static createFrom(source: any = {}) {
	        return new RadioStatus(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.supported = source["supported"];
	        this.name = source["name"];
	        this.features = source["features"];
	        this.ssid = source["ssid"];
	        this.wifiConnected = source["wifiConnected"];
	        this.ip = source["ip"];
	        this.port = source["port"];
	        this.wifiActive = source["wifiActive"];
	        this.passkeySupported = source["passkeySupported"];
	        this.rssi = source["rssi"];
	        this.txPower = source["txPower"];
	        this.safeMode = source["safeMode"];
	        this.tooWarm = source["tooWarm"];
	        this.clients = this.convertValues(source["clients"], RadioClient);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class SSHKeyRecord {
	    id: number;
	    label: string;
	    pub?: string;
	    ssh?: string;
	    key?: boolean;
	    alg?: string;
	    bits?: number;
	
	    static createFrom(source: any = {}) {
	        return new SSHKeyRecord(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.label = source["label"];
	        this.pub = source["pub"];
	        this.ssh = source["ssh"];
	        this.key = source["key"];
	        this.alg = source["alg"];
	        this.bits = source["bits"];
	    }
	}
	export class Storage {
	    usedEntries: number;
	    freeEntries: number;
	    totalEntries: number;
	    entryBytes: number;
	    partitionBytes: number;
	    containerBytes: number;
	    maxContainerBytes: number;
	    maxObjects: number;
	    maxObjectBytes: number;
	    objects: number;
	    pagesUsed: number;
	    pageBytes: number;
	    eraseCycles: number;
	
	    static createFrom(source: any = {}) {
	        return new Storage(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.usedEntries = source["usedEntries"];
	        this.freeEntries = source["freeEntries"];
	        this.totalEntries = source["totalEntries"];
	        this.entryBytes = source["entryBytes"];
	        this.partitionBytes = source["partitionBytes"];
	        this.containerBytes = source["containerBytes"];
	        this.maxContainerBytes = source["maxContainerBytes"];
	        this.maxObjects = source["maxObjects"];
	        this.maxObjectBytes = source["maxObjectBytes"];
	        this.objects = source["objects"];
	        this.pagesUsed = source["pagesUsed"];
	        this.pageBytes = source["pageBytes"];
	        this.eraseCycles = source["eraseCycles"];
	    }
	}
	export class TriggerStatus {
	    seq: number;
	    presses: number;
	    holdMs: number;
	    result: string;
	
	    static createFrom(source: any = {}) {
	        return new TriggerStatus(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.seq = source["seq"];
	        this.presses = source["presses"];
	        this.holdMs = source["holdMs"];
	        this.result = source["result"];
	    }
	}

}

export namespace gitsign {
	
	export class Status {
	    git: boolean;
	    email: string;
	    key: string;
	    format: string;
	    sign: boolean;
	    agent: string;
	    envSet: boolean;
	    envLine: string;
	    os: string;
	
	    static createFrom(source: any = {}) {
	        return new Status(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.git = source["git"];
	        this.email = source["email"];
	        this.key = source["key"];
	        this.format = source["format"];
	        this.sign = source["sign"];
	        this.agent = source["agent"];
	        this.envSet = source["envSet"];
	        this.envLine = source["envLine"];
	        this.os = source["os"];
	    }
	}

}

export namespace health {
	
	export class Item {
	    key: string;
	    title: string;
	    value: string;
	    detail: string;
	    level: string;
	    percent: number;
	    action: string;
	
	    static createFrom(source: any = {}) {
	        return new Item(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.key = source["key"];
	        this.title = source["title"];
	        this.value = source["value"];
	        this.detail = source["detail"];
	        this.level = source["level"];
	        this.percent = source["percent"];
	        this.action = source["action"];
	    }
	}
	export class View {
	    label: string;
	    level: string;
	    items: Item[];
	
	    static createFrom(source: any = {}) {
	        return new View(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.label = source["label"];
	        this.level = source["level"];
	        this.items = this.convertValues(source["items"], Item);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace passkey {
	
	export class Credential {
	    id: string;
	    rpId: string;
	    userName: string;
	    displayName: string;
	    created: number;
	    protect: number;
	    uses: number;
	    lastUsed: number;
	    lastVia: string;
	
	    static createFrom(source: any = {}) {
	        return new Credential(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.rpId = source["rpId"];
	        this.userName = source["userName"];
	        this.displayName = source["displayName"];
	        this.created = source["created"];
	        this.protect = source["protect"];
	        this.uses = source["uses"];
	        this.lastUsed = source["lastUsed"];
	        this.lastVia = source["lastVia"];
	    }
	}
	export class Storage {
	    usedEntries: number;
	    freeEntries: number;
	    totalEntries: number;
	    entryBytes: number;
	    partitionBytes: number;
	
	    static createFrom(source: any = {}) {
	        return new Storage(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.usedEntries = source["usedEntries"];
	        this.freeEntries = source["freeEntries"];
	        this.totalEntries = source["totalEntries"];
	        this.entryBytes = source["entryBytes"];
	        this.partitionBytes = source["partitionBytes"];
	    }
	}
	export class Status {
	    firmware: string;
	    version: string;
	    chip: string;
	    deviceId: string;
	    ready: boolean;
	    pinSet: boolean;
	    pinRetries: number;
	    credentials: number;
	    maxCredentials: number;
	    touch: string;
	    rgbLed: boolean;
	    rename: boolean;
	    usage: boolean;
	    extensions: string[];
	    credentialBytes: number;
	    storage: Storage;
	    combined: boolean;
	
	    static createFrom(source: any = {}) {
	        return new Status(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.firmware = source["firmware"];
	        this.version = source["version"];
	        this.chip = source["chip"];
	        this.deviceId = source["deviceId"];
	        this.ready = source["ready"];
	        this.pinSet = source["pinSet"];
	        this.pinRetries = source["pinRetries"];
	        this.credentials = source["credentials"];
	        this.maxCredentials = source["maxCredentials"];
	        this.touch = source["touch"];
	        this.rgbLed = source["rgbLed"];
	        this.rename = source["rename"];
	        this.usage = source["usage"];
	        this.extensions = source["extensions"];
	        this.credentialBytes = source["credentialBytes"];
	        this.storage = this.convertValues(source["storage"], Storage);
	        this.combined = source["combined"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace pgpkey {
	
	export class Key {
	    fingerprint: string;
	    keyId: string;
	    armored: string;
	
	    static createFrom(source: any = {}) {
	        return new Key(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.fingerprint = source["fingerprint"];
	        this.keyId = source["keyId"];
	        this.armored = source["armored"];
	    }
	}
	export class Result {
	    valid: boolean;
	    key: string;
	    fingerprint: string;
	    signed: string;
	    message: string;
	
	    static createFrom(source: any = {}) {
	        return new Result(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.valid = source["valid"];
	        this.key = source["key"];
	        this.fingerprint = source["fingerprint"];
	        this.signed = source["signed"];
	        this.message = source["message"];
	    }
	}

}

export namespace pwcheck {
	
	export class Leak {
	    id: number;
	    count: number;
	    updated: number;
	
	    static createFrom(source: any = {}) {
	        return new Leak(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.count = source["count"];
	        this.updated = source["updated"];
	    }
	}
	export class Row {
	    id: number;
	    title: string;
	    username: string;
	    weak: string;
	    same: string[];
	    old: boolean;
	    updated: number;
	
	    static createFrom(source: any = {}) {
	        return new Row(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.title = source["title"];
	        this.username = source["username"];
	        this.weak = source["weak"];
	        this.same = source["same"];
	        this.old = source["old"];
	        this.updated = source["updated"];
	    }
	}
	export class Report {
	    checked: number;
	    rows: Row[];
	
	    static createFrom(source: any = {}) {
	        return new Report(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.checked = source["checked"];
	        this.rows = this.convertValues(source["rows"], Row);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace pwdb {
	
	export class Field {
	    name: string;
	    value: string;
	
	    static createFrom(source: any = {}) {
	        return new Field(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.value = source["value"];
	    }
	}
	export class TOTP {
	    secret: string;
	    algorithm: string;
	    digits: number;
	    period: number;
	
	    static createFrom(source: any = {}) {
	        return new TOTP(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.secret = source["secret"];
	        this.algorithm = source["algorithm"];
	        this.digits = source["digits"];
	        this.period = source["period"];
	    }
	}
	export class Account {
	    id: number;
	    title: string;
	    username: string;
	    email: string;
	    password: string;
	    notes: string;
	    folder: string;
	    urls: string[];
	    totp?: TOTP;
	    fields: Field[];
	    updated: number;
	
	    static createFrom(source: any = {}) {
	        return new Account(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.title = source["title"];
	        this.username = source["username"];
	        this.email = source["email"];
	        this.password = source["password"];
	        this.notes = source["notes"];
	        this.folder = source["folder"];
	        this.urls = source["urls"];
	        this.totp = this.convertValues(source["totp"], TOTP);
	        this.fields = this.convertValues(source["fields"], Field);
	        this.updated = source["updated"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	

}

export namespace sealfile {
	
	export class Opened {
	    id: string;
	    path: string;
	    name: string;
	    local: string;
	    state: string;
	    message: string;
	    saved: number;
	
	    static createFrom(source: any = {}) {
	        return new Opened(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.path = source["path"];
	        this.name = source["name"];
	        this.local = source["local"];
	        this.state = source["state"];
	        this.message = source["message"];
	        this.saved = source["saved"];
	    }
	}

}

export namespace server {
	
	export class SetupRequest {
	    name: string;
	    host: string;
	    port: number;
	    user: string;
	    folder: string;
	    hostKey: string;
	    method: string;
	    password: string;
	    keyPath: string;
	    keyPassphrase: string;
	    sudoPassword: string;
	    useKey: string;
	    outside: string;
	    outsidePort: number;
	
	    static createFrom(source: any = {}) {
	        return new SetupRequest(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.host = source["host"];
	        this.port = source["port"];
	        this.user = source["user"];
	        this.folder = source["folder"];
	        this.hostKey = source["hostKey"];
	        this.method = source["method"];
	        this.password = source["password"];
	        this.keyPath = source["keyPath"];
	        this.keyPassphrase = source["keyPassphrase"];
	        this.sudoPassword = source["sudoPassword"];
	        this.useKey = source["useKey"];
	        this.outside = source["outside"];
	        this.outsidePort = source["outsidePort"];
	    }
	}
	export class Address {
	    host: string;
	    port: number;
	
	    static createFrom(source: any = {}) {
	        return new Address(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.host = source["host"];
	        this.port = source["port"];
	    }
	}
	export class AddKeyRequest {
	    key: string;
	    name: string;
	    serverId: string;
	    setup: SetupRequest;
	
	    static createFrom(source: any = {}) {
	        return new AddKeyRequest(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.key = source["key"];
	        this.name = source["name"];
	        this.serverId = source["serverId"];
	        this.setup = this.convertValues(source["setup"], SetupRequest);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class AddedKey {
	    server: string;
	    already: boolean;
	    works: boolean;
	    note: string;
	
	    static createFrom(source: any = {}) {
	        return new AddedKey(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.server = source["server"];
	        this.already = source["already"];
	        this.works = source["works"];
	        this.note = source["note"];
	    }
	}
	export class BackupFile {
	    path: string;
	    name: string;
	    size: number;
	    modified: number;
	
	    static createFrom(source: any = {}) {
	        return new BackupFile(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.path = source["path"];
	        this.name = source["name"];
	        this.size = source["size"];
	        this.modified = source["modified"];
	    }
	}
	export class BoardKey {
	    label: string;
	    type: string;
	    line: string;
	
	    static createFrom(source: any = {}) {
	        return new BoardKey(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.label = source["label"];
	        this.type = source["type"];
	        this.line = source["line"];
	    }
	}
	export class Contents {
	    machines: number;
	    vaults: number;
	    containers: number;
	    reachable: boolean;
	    busy: boolean;
	
	    static createFrom(source: any = {}) {
	        return new Contents(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.machines = source["machines"];
	        this.vaults = source["vaults"];
	        this.containers = source["containers"];
	        this.reachable = source["reachable"];
	        this.busy = source["busy"];
	    }
	}
	export class Owner {
	    session: string;
	    pc: string;
	    since: number;
	    quiet: number;
	    mine: boolean;
	    here: boolean;
	
	    static createFrom(source: any = {}) {
	        return new Owner(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.session = source["session"];
	        this.pc = source["pc"];
	        this.since = source["since"];
	        this.quiet = source["quiet"];
	        this.mine = source["mine"];
	        this.here = source["here"];
	    }
	}
	export class DriveView {
	    id: string;
	    server: string;
	    serverName: string;
	    name: string;
	    size: number;
	    used: number;
	    created: number;
	    owner?: Owner;
	    open: boolean;
	    path: string;
	    error: string;
	    hasPassword: boolean;
	    keyfileFid: string;
	    mounted: boolean;
	    mountPoint: string;
	    vaultId: string;
	
	    static createFrom(source: any = {}) {
	        return new DriveView(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.server = source["server"];
	        this.serverName = source["serverName"];
	        this.name = source["name"];
	        this.size = source["size"];
	        this.used = source["used"];
	        this.created = source["created"];
	        this.owner = this.convertValues(source["owner"], Owner);
	        this.open = source["open"];
	        this.path = source["path"];
	        this.error = source["error"];
	        this.hasPassword = source["hasPassword"];
	        this.keyfileFid = source["keyfileFid"];
	        this.mounted = source["mounted"];
	        this.mountPoint = source["mountPoint"];
	        this.vaultId = source["vaultId"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class Entry {
	    name: string;
	    size: number;
	    modified: number;
	    dir: boolean;
	    link: boolean;
	    protected: boolean;
	
	    static createFrom(source: any = {}) {
	        return new Entry(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.size = source["size"];
	        this.modified = source["modified"];
	        this.dir = source["dir"];
	        this.link = source["link"];
	        this.protected = source["protected"];
	    }
	}
	export class OpenFile {
	    id: string;
	    place: string;
	    path: string;
	    name: string;
	    local: string;
	    state: string;
	    message: string;
	    saved: number;
	
	    static createFrom(source: any = {}) {
	        return new OpenFile(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.place = source["place"];
	        this.path = source["path"];
	        this.name = source["name"];
	        this.local = source["local"];
	        this.state = source["state"];
	        this.message = source["message"];
	        this.saved = source["saved"];
	    }
	}
	
	export class RemoveOptions {
	    serverKey: boolean;
	    boardKey: boolean;
	    data: boolean;
	
	    static createFrom(source: any = {}) {
	        return new RemoveOptions(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.serverKey = source["serverKey"];
	        this.boardKey = source["boardKey"];
	        this.data = source["data"];
	    }
	}
	
	export class Speed {
	    upload: number;
	    download: number;
	    diskWrite: number;
	    diskRead: number;
	    latency: number;
	
	    static createFrom(source: any = {}) {
	        return new Speed(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.upload = source["upload"];
	        this.download = source["download"];
	        this.diskWrite = source["diskWrite"];
	        this.diskRead = source["diskRead"];
	        this.latency = source["latency"];
	    }
	}
	export class Step {
	    id: string;
	    title: string;
	    state: string;
	    detail: string;
	    error: string;
	    need: string;
	
	    static createFrom(source: any = {}) {
	        return new Step(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.title = source["title"];
	        this.state = source["state"];
	        this.detail = source["detail"];
	        this.error = source["error"];
	        this.need = source["need"];
	    }
	}
	export class SetupState {
	    steps: Step[];
	    running: boolean;
	    done: boolean;
	    failed: boolean;
	    serverId: string;
	    speed?: Speed;
	
	    static createFrom(source: any = {}) {
	        return new SetupState(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.steps = this.convertValues(source["steps"], Step);
	        this.running = source["running"];
	        this.done = source["done"];
	        this.failed = source["failed"];
	        this.serverId = source["serverId"];
	        this.speed = this.convertValues(source["speed"], Speed);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	
	
	export class Traffic {
	    kind: string;
	    server: string;
	    id: string;
	    read: number;
	    written: number;
	    ms: number;
	    up: boolean;
	    at: number;
	
	    static createFrom(source: any = {}) {
	        return new Traffic(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.kind = source["kind"];
	        this.server = source["server"];
	        this.id = source["id"];
	        this.read = source["read"];
	        this.written = source["written"];
	        this.ms = source["ms"];
	        this.up = source["up"];
	        this.at = source["at"];
	    }
	}
	export class Transfer {
	    id: string;
	    kind: string;
	    from: string;
	    to: string;
	    dir: string;
	    title: string;
	    state: string;
	    current: string;
	    note: string;
	    done: number;
	    total: number;
	    filesDone: number;
	    files: number;
	    skipped: number;
	    speed: number;
	    errors: string[];
	    names: string[];
	    started: number;
	    ended: number;
	
	    static createFrom(source: any = {}) {
	        return new Transfer(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.kind = source["kind"];
	        this.from = source["from"];
	        this.to = source["to"];
	        this.dir = source["dir"];
	        this.title = source["title"];
	        this.state = source["state"];
	        this.current = source["current"];
	        this.note = source["note"];
	        this.done = source["done"];
	        this.total = source["total"];
	        this.filesDone = source["filesDone"];
	        this.files = source["files"];
	        this.skipped = source["skipped"];
	        this.speed = source["speed"];
	        this.errors = source["errors"];
	        this.names = source["names"];
	        this.started = source["started"];
	        this.ended = source["ended"];
	    }
	}
	export class TransferRequest {
	    kind: string;
	    from: string;
	    paths: string[];
	    to: string;
	    dir: string;
	    policy: string;
	
	    static createFrom(source: any = {}) {
	        return new TransferRequest(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.kind = source["kind"];
	        this.from = source["from"];
	        this.paths = source["paths"];
	        this.to = source["to"];
	        this.dir = source["dir"];
	        this.policy = source["policy"];
	    }
	}
	export class VaultInfo {
	    id: string;
	    server: string;
	    serverName: string;
	    name: string;
	    created: number;
	    open: boolean;
	    place: string;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new VaultInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.server = source["server"];
	        this.serverName = source["serverName"];
	        this.name = source["name"];
	        this.created = source["created"];
	        this.open = source["open"];
	        this.place = source["place"];
	        this.error = source["error"];
	    }
	}
	export class VaultKey {
	    folder: string;
	    password: string;
	
	    static createFrom(source: any = {}) {
	        return new VaultKey(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.folder = source["folder"];
	        this.password = source["password"];
	    }
	}
	export class View {
	    id: string;
	    name: string;
	    host: string;
	    port: number;
	    user: string;
	    folder: string;
	    fingerprint: string;
	    key: string;
	    board: string;
	    outside: string;
	    outsidePort: number;
	    inside: boolean;
	    via: string;
	    connected: boolean;
	    error: string;
	    free: number;
	    total: number;
	    checked: number;
	
	    static createFrom(source: any = {}) {
	        return new View(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.host = source["host"];
	        this.port = source["port"];
	        this.user = source["user"];
	        this.folder = source["folder"];
	        this.fingerprint = source["fingerprint"];
	        this.key = source["key"];
	        this.board = source["board"];
	        this.outside = source["outside"];
	        this.outsidePort = source["outsidePort"];
	        this.inside = source["inside"];
	        this.via = source["via"];
	        this.connected = source["connected"];
	        this.error = source["error"];
	        this.free = source["free"];
	        this.total = source["total"];
	        this.checked = source["checked"];
	    }
	}

}

export namespace slots {
	
	export class SyncState {
	    pending?: string;
	    synced?: boolean;
	    counts?: boolean;
	    main?: number;
	    backup?: number;
	
	    static createFrom(source: any = {}) {
	        return new SyncState(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.pending = source["pending"];
	        this.synced = source["synced"];
	        this.counts = source["counts"];
	        this.main = source["main"];
	        this.backup = source["backup"];
	    }
	}

}

export namespace sshcert {
	
	export class Request {
	    publicKey: string;
	    host: boolean;
	    principals: string[];
	    days: number;
	    keyId: string;
	
	    static createFrom(source: any = {}) {
	        return new Request(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.publicKey = source["publicKey"];
	        this.host = source["host"];
	        this.principals = source["principals"];
	        this.days = source["days"];
	        this.keyId = source["keyId"];
	    }
	}

}

export namespace vault {
	
	export class CreateRequest {
	    name: string;
	    path: string;
	    sizeMb: number;
	    password: string;
	    encryption: string;
	    hash: string;
	    filesystem: string;
	    pim: number;
	    fullFormat: boolean;
	    keyfileSize: number;
	
	    static createFrom(source: any = {}) {
	        return new CreateRequest(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.path = source["path"];
	        this.sizeMb = source["sizeMb"];
	        this.password = source["password"];
	        this.encryption = source["encryption"];
	        this.hash = source["hash"];
	        this.filesystem = source["filesystem"];
	        this.pim = source["pim"];
	        this.fullFormat = source["fullFormat"];
	        this.keyfileSize = source["keyfileSize"];
	    }
	}
	export class KeyfileChoice {
	    id: number;
	    label: string;
	
	    static createFrom(source: any = {}) {
	        return new KeyfileChoice(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.label = source["label"];
	    }
	}
	export class View {
	    id: string;
	    name: string;
	    path: string;
	    keyfileId: number;
	    keyfileFid: string;
	    hasPassword: boolean;
	    created: string;
	    deviceSerial: string;
	    hash?: string;
	    pim?: number;
	    encryption?: string;
	    nextKeyfileId?: number;
	    nextKeyfileFid?: string;
	    letter?: string;
	    mountDir?: string;
	    keyLabel?: string;
	    server?: string;
	    serverItem?: string;
	    exists: boolean;
	    mounted: boolean;
	    mountPoint: string;
	    keyfileOnDevice: boolean;
	    keyfileChecked: boolean;
	    keyReady: boolean;
	    own: boolean;
	    board: string;
	    otherBoard: boolean;
	    size: number;
	
	    static createFrom(source: any = {}) {
	        return new View(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.path = source["path"];
	        this.keyfileId = source["keyfileId"];
	        this.keyfileFid = source["keyfileFid"];
	        this.hasPassword = source["hasPassword"];
	        this.created = source["created"];
	        this.deviceSerial = source["deviceSerial"];
	        this.hash = source["hash"];
	        this.pim = source["pim"];
	        this.encryption = source["encryption"];
	        this.nextKeyfileId = source["nextKeyfileId"];
	        this.nextKeyfileFid = source["nextKeyfileFid"];
	        this.letter = source["letter"];
	        this.mountDir = source["mountDir"];
	        this.keyLabel = source["keyLabel"];
	        this.server = source["server"];
	        this.serverItem = source["serverItem"];
	        this.exists = source["exists"];
	        this.mounted = source["mounted"];
	        this.mountPoint = source["mountPoint"];
	        this.keyfileOnDevice = source["keyfileOnDevice"];
	        this.keyfileChecked = source["keyfileChecked"];
	        this.keyReady = source["keyReady"];
	        this.own = source["own"];
	        this.board = source["board"];
	        this.otherBoard = source["otherBoard"];
	        this.size = source["size"];
	    }
	}
	export class OpenResult {
	    vault?: View;
	    choices: KeyfileChoice[];
	
	    static createFrom(source: any = {}) {
	        return new OpenResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.vault = this.convertValues(source["vault"], View);
	        this.choices = this.convertValues(source["choices"], KeyfileChoice);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class Vault {
	    id: string;
	    name: string;
	    path: string;
	    keyfileId: number;
	    keyfileFid: string;
	    hasPassword: boolean;
	    created: string;
	    deviceSerial: string;
	    hash?: string;
	    pim?: number;
	    encryption?: string;
	    nextKeyfileId?: number;
	    nextKeyfileFid?: string;
	    letter?: string;
	    mountDir?: string;
	    keyLabel?: string;
	    server?: string;
	    serverItem?: string;
	
	    static createFrom(source: any = {}) {
	        return new Vault(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.path = source["path"];
	        this.keyfileId = source["keyfileId"];
	        this.keyfileFid = source["keyfileFid"];
	        this.hasPassword = source["hasPassword"];
	        this.created = source["created"];
	        this.deviceSerial = source["deviceSerial"];
	        this.hash = source["hash"];
	        this.pim = source["pim"];
	        this.encryption = source["encryption"];
	        this.nextKeyfileId = source["nextKeyfileId"];
	        this.nextKeyfileFid = source["nextKeyfileFid"];
	        this.letter = source["letter"];
	        this.mountDir = source["mountDir"];
	        this.keyLabel = source["keyLabel"];
	        this.server = source["server"];
	        this.serverItem = source["serverItem"];
	    }
	}

}

export namespace veracrypt {
	
	export class Info {
	    installed: boolean;
	    path: string;
	    formatPath: string;
	    version: string;
	    os: string;
	    fuse: string;
	    broken: boolean;
	    brokenReason: string;
	    outdated: boolean;
	    canHidden: boolean;
	    canCreatePim: boolean;
	    canList: boolean;
	    encryptions: string[];
	    hashes: string[];
	    filesystems: string[];
	
	    static createFrom(source: any = {}) {
	        return new Info(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.installed = source["installed"];
	        this.path = source["path"];
	        this.formatPath = source["formatPath"];
	        this.version = source["version"];
	        this.os = source["os"];
	        this.fuse = source["fuse"];
	        this.broken = source["broken"];
	        this.brokenReason = source["brokenReason"];
	        this.outdated = source["outdated"];
	        this.canHidden = source["canHidden"];
	        this.canCreatePim = source["canCreatePim"];
	        this.canList = source["canList"];
	        this.encryptions = source["encryptions"];
	        this.hashes = source["hashes"];
	        this.filesystems = source["filesystems"];
	    }
	}

}

export namespace vmachine {
	
	export class Distro {
	    id: string;
	    name: string;
	    note: string;
	    arches: string[];
	    auto: boolean;
	
	    static createFrom(source: any = {}) {
	        return new Distro(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.note = source["note"];
	        this.arches = source["arches"];
	        this.auto = source["auto"];
	    }
	}
	export class Info {
	    installed: boolean;
	    dir: string;
	    hostArch: string;
	    arches: string[];
	    accel: string;
	    install: string;
	    canBridge: boolean;
	    canPci: boolean;
	    canGl: boolean;
	
	    static createFrom(source: any = {}) {
	        return new Info(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.installed = source["installed"];
	        this.dir = source["dir"];
	        this.hostArch = source["hostArch"];
	        this.arches = source["arches"];
	        this.accel = source["accel"];
	        this.install = source["install"];
	        this.canBridge = source["canBridge"];
	        this.canPci = source["canPci"];
	        this.canGl = source["canGl"];
	    }
	}
	export class VM {
	    id: string;
	    name: string;
	    os: string;
	    arch: string;
	    vaultId: string;
	    diskGb: number;
	    memoryMb: number;
	    cpus: number;
	    network: string;
	    bridge: string;
	    gpu: string;
	    pci: string[];
	    iso: string;
	    distro: string;
	    auto: boolean;
	    user: string;
	    password?: string;
	    desktop: boolean;
	    desktopSet: boolean;
	    sshPort: number;
	    ssh: string;
	    sshKey: string;
	    seeded: boolean;
	    created: string;
	    lockAfter: boolean;
	    win11: boolean;
	    bypass: boolean;
	    storage: string;
	    cipher: string;
	    bootDisc: boolean;
	    usb: string[];
	    forwards: string[];
	    cpuModel: string;
	    threads: number;
	    mac: string;
	    extra: string;
	    shares: string[];
	    layout: number;
	    rev: number;
	    changed: number;
	
	    static createFrom(source: any = {}) {
	        return new VM(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.os = source["os"];
	        this.arch = source["arch"];
	        this.vaultId = source["vaultId"];
	        this.diskGb = source["diskGb"];
	        this.memoryMb = source["memoryMb"];
	        this.cpus = source["cpus"];
	        this.network = source["network"];
	        this.bridge = source["bridge"];
	        this.gpu = source["gpu"];
	        this.pci = source["pci"];
	        this.iso = source["iso"];
	        this.distro = source["distro"];
	        this.auto = source["auto"];
	        this.user = source["user"];
	        this.password = source["password"];
	        this.desktop = source["desktop"];
	        this.desktopSet = source["desktopSet"];
	        this.sshPort = source["sshPort"];
	        this.ssh = source["ssh"];
	        this.sshKey = source["sshKey"];
	        this.seeded = source["seeded"];
	        this.created = source["created"];
	        this.lockAfter = source["lockAfter"];
	        this.win11 = source["win11"];
	        this.bypass = source["bypass"];
	        this.storage = source["storage"];
	        this.cipher = source["cipher"];
	        this.bootDisc = source["bootDisc"];
	        this.usb = source["usb"];
	        this.forwards = source["forwards"];
	        this.cpuModel = source["cpuModel"];
	        this.threads = source["threads"];
	        this.mac = source["mac"];
	        this.extra = source["extra"];
	        this.shares = source["shares"];
	        this.layout = source["layout"];
	        this.rev = source["rev"];
	        this.changed = source["changed"];
	    }
	}
	export class OpenResult {
	    machine?: VM;
	    added: boolean;
	    choices: vault.KeyfileChoice[];
	
	    static createFrom(source: any = {}) {
	        return new OpenResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.machine = this.convertValues(source["machine"], VM);
	        this.added = source["added"];
	        this.choices = this.convertValues(source["choices"], vault.KeyfileChoice);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class PCIDevice {
	    address: string;
	    name: string;
	    class: string;
	    driver: string;
	
	    static createFrom(source: any = {}) {
	        return new PCIDevice(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.address = source["address"];
	        this.name = source["name"];
	        this.class = source["class"];
	        this.driver = source["driver"];
	    }
	}
	export class Request {
	    name: string;
	    os: string;
	    distro: string;
	    iso: string;
	    auto: boolean;
	    user: string;
	    password: string;
	    ssh: string;
	    sshKey: string;
	    desktop: boolean;
	    diskGb: number;
	    memoryMb: number;
	    cpus: number;
	    network: string;
	    bridge: string;
	    gpu: string;
	    pci: string[];
	    arch: string;
	    win11: boolean;
	    bypass: boolean;
	    storage: string;
	    cipher: string;
	    folder: string;
	
	    static createFrom(source: any = {}) {
	        return new Request(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.os = source["os"];
	        this.distro = source["distro"];
	        this.iso = source["iso"];
	        this.auto = source["auto"];
	        this.user = source["user"];
	        this.password = source["password"];
	        this.ssh = source["ssh"];
	        this.sshKey = source["sshKey"];
	        this.desktop = source["desktop"];
	        this.diskGb = source["diskGb"];
	        this.memoryMb = source["memoryMb"];
	        this.cpus = source["cpus"];
	        this.network = source["network"];
	        this.bridge = source["bridge"];
	        this.gpu = source["gpu"];
	        this.pci = source["pci"];
	        this.arch = source["arch"];
	        this.win11 = source["win11"];
	        this.bypass = source["bypass"];
	        this.storage = source["storage"];
	        this.cipher = source["cipher"];
	        this.folder = source["folder"];
	    }
	}
	export class SSHSetup {
	    mode: string;
	    user: string;
	    password: string;
	    key: string;
	
	    static createFrom(source: any = {}) {
	        return new SSHSetup(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.mode = source["mode"];
	        this.user = source["user"];
	        this.password = source["password"];
	        this.key = source["key"];
	    }
	}
	export class ServerMachine {
	    id: string;
	    name: string;
	    os: string;
	    arch: string;
	    vaultId: string;
	    diskGb: number;
	    memoryMb: number;
	    cpus: number;
	    network: string;
	    bridge: string;
	    gpu: string;
	    pci: string[];
	    iso: string;
	    distro: string;
	    auto: boolean;
	    user: string;
	    password?: string;
	    desktop: boolean;
	    desktopSet: boolean;
	    sshPort: number;
	    ssh: string;
	    sshKey: string;
	    seeded: boolean;
	    created: string;
	    lockAfter: boolean;
	    win11: boolean;
	    bypass: boolean;
	    storage: string;
	    cipher: string;
	    bootDisc: boolean;
	    usb: string[];
	    forwards: string[];
	    cpuModel: string;
	    threads: number;
	    mac: string;
	    extra: string;
	    shares: string[];
	    layout: number;
	    rev: number;
	    changed: number;
	    running: boolean;
	    unlocked: boolean;
	    diskPath: string;
	    vaultName: string;
	    setup: boolean;
	    setupText: string;
	    stalled: string;
	    stopping: number;
	    screen: boolean;
	    sshCommand: string;
	    file: string;
	    exists: boolean;
	    size: number;
	    portable: boolean;
	    keyReady: boolean;
	    own: boolean;
	    board: string;
	    otherBoard: boolean;
	    notes: string[];
	    server: string;
	    serverName: string;
	    owner?: server.Owner;
	    here: boolean;
	    state: string;
	    stateText: string;
	    error: string;
	    used: number;
	
	    static createFrom(source: any = {}) {
	        return new ServerMachine(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.os = source["os"];
	        this.arch = source["arch"];
	        this.vaultId = source["vaultId"];
	        this.diskGb = source["diskGb"];
	        this.memoryMb = source["memoryMb"];
	        this.cpus = source["cpus"];
	        this.network = source["network"];
	        this.bridge = source["bridge"];
	        this.gpu = source["gpu"];
	        this.pci = source["pci"];
	        this.iso = source["iso"];
	        this.distro = source["distro"];
	        this.auto = source["auto"];
	        this.user = source["user"];
	        this.password = source["password"];
	        this.desktop = source["desktop"];
	        this.desktopSet = source["desktopSet"];
	        this.sshPort = source["sshPort"];
	        this.ssh = source["ssh"];
	        this.sshKey = source["sshKey"];
	        this.seeded = source["seeded"];
	        this.created = source["created"];
	        this.lockAfter = source["lockAfter"];
	        this.win11 = source["win11"];
	        this.bypass = source["bypass"];
	        this.storage = source["storage"];
	        this.cipher = source["cipher"];
	        this.bootDisc = source["bootDisc"];
	        this.usb = source["usb"];
	        this.forwards = source["forwards"];
	        this.cpuModel = source["cpuModel"];
	        this.threads = source["threads"];
	        this.mac = source["mac"];
	        this.extra = source["extra"];
	        this.shares = source["shares"];
	        this.layout = source["layout"];
	        this.rev = source["rev"];
	        this.changed = source["changed"];
	        this.running = source["running"];
	        this.unlocked = source["unlocked"];
	        this.diskPath = source["diskPath"];
	        this.vaultName = source["vaultName"];
	        this.setup = source["setup"];
	        this.setupText = source["setupText"];
	        this.stalled = source["stalled"];
	        this.stopping = source["stopping"];
	        this.screen = source["screen"];
	        this.sshCommand = source["sshCommand"];
	        this.file = source["file"];
	        this.exists = source["exists"];
	        this.size = source["size"];
	        this.portable = source["portable"];
	        this.keyReady = source["keyReady"];
	        this.own = source["own"];
	        this.board = source["board"];
	        this.otherBoard = source["otherBoard"];
	        this.notes = source["notes"];
	        this.server = source["server"];
	        this.serverName = source["serverName"];
	        this.owner = this.convertValues(source["owner"], server.Owner);
	        this.here = source["here"];
	        this.state = source["state"];
	        this.stateText = source["stateText"];
	        this.error = source["error"];
	        this.used = source["used"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class Status {
	    id: string;
	    name: string;
	    os: string;
	    arch: string;
	    vaultId: string;
	    diskGb: number;
	    memoryMb: number;
	    cpus: number;
	    network: string;
	    bridge: string;
	    gpu: string;
	    pci: string[];
	    iso: string;
	    distro: string;
	    auto: boolean;
	    user: string;
	    password?: string;
	    desktop: boolean;
	    desktopSet: boolean;
	    sshPort: number;
	    ssh: string;
	    sshKey: string;
	    seeded: boolean;
	    created: string;
	    lockAfter: boolean;
	    win11: boolean;
	    bypass: boolean;
	    storage: string;
	    cipher: string;
	    bootDisc: boolean;
	    usb: string[];
	    forwards: string[];
	    cpuModel: string;
	    threads: number;
	    mac: string;
	    extra: string;
	    shares: string[];
	    layout: number;
	    rev: number;
	    changed: number;
	    running: boolean;
	    unlocked: boolean;
	    diskPath: string;
	    vaultName: string;
	    setup: boolean;
	    setupText: string;
	    stalled: string;
	    stopping: number;
	    screen: boolean;
	    sshCommand: string;
	    file: string;
	    exists: boolean;
	    size: number;
	    portable: boolean;
	    keyReady: boolean;
	    own: boolean;
	    board: string;
	    otherBoard: boolean;
	    notes: string[];
	
	    static createFrom(source: any = {}) {
	        return new Status(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.os = source["os"];
	        this.arch = source["arch"];
	        this.vaultId = source["vaultId"];
	        this.diskGb = source["diskGb"];
	        this.memoryMb = source["memoryMb"];
	        this.cpus = source["cpus"];
	        this.network = source["network"];
	        this.bridge = source["bridge"];
	        this.gpu = source["gpu"];
	        this.pci = source["pci"];
	        this.iso = source["iso"];
	        this.distro = source["distro"];
	        this.auto = source["auto"];
	        this.user = source["user"];
	        this.password = source["password"];
	        this.desktop = source["desktop"];
	        this.desktopSet = source["desktopSet"];
	        this.sshPort = source["sshPort"];
	        this.ssh = source["ssh"];
	        this.sshKey = source["sshKey"];
	        this.seeded = source["seeded"];
	        this.created = source["created"];
	        this.lockAfter = source["lockAfter"];
	        this.win11 = source["win11"];
	        this.bypass = source["bypass"];
	        this.storage = source["storage"];
	        this.cipher = source["cipher"];
	        this.bootDisc = source["bootDisc"];
	        this.usb = source["usb"];
	        this.forwards = source["forwards"];
	        this.cpuModel = source["cpuModel"];
	        this.threads = source["threads"];
	        this.mac = source["mac"];
	        this.extra = source["extra"];
	        this.shares = source["shares"];
	        this.layout = source["layout"];
	        this.rev = source["rev"];
	        this.changed = source["changed"];
	        this.running = source["running"];
	        this.unlocked = source["unlocked"];
	        this.diskPath = source["diskPath"];
	        this.vaultName = source["vaultName"];
	        this.setup = source["setup"];
	        this.setupText = source["setupText"];
	        this.stalled = source["stalled"];
	        this.stopping = source["stopping"];
	        this.screen = source["screen"];
	        this.sshCommand = source["sshCommand"];
	        this.file = source["file"];
	        this.exists = source["exists"];
	        this.size = source["size"];
	        this.portable = source["portable"];
	        this.keyReady = source["keyReady"];
	        this.own = source["own"];
	        this.board = source["board"];
	        this.otherBoard = source["otherBoard"];
	        this.notes = source["notes"];
	    }
	}
	export class USBDevice {
	    id: string;
	    name: string;
	    ready: boolean;
	    driver?: string;
	    input?: boolean;
	    last?: boolean;
	
	    static createFrom(source: any = {}) {
	        return new USBDevice(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.ready = source["ready"];
	        this.driver = source["driver"];
	        this.input = source["input"];
	        this.last = source["last"];
	    }
	}

}

