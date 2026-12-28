// SPDX-License-Identifier: GPL-3.0-only
import SwiftUI
import UIKit
import LocalAuthentication
import AVFoundation

let emerald = Color(red:0.28,green:0.87,blue:0.67)
let canvasColor = Color(red:0.063,green:0.075,blue:0.08)
let panel = Color(red:0.11,green:0.134,blue:0.138)

@main struct SecureRelay:App {
    var body:some Scene { WindowGroup { Home().preferredColorScheme(.dark).tint(emerald) } }
}

struct Home:View {
    @Environment(\.scenePhase) var phase
    @AppStorage("pins") var stored = Data()
    @Environment(\.openURL) var openURL
    @State var deviceName=""
    @State var states=[String:String]()
    @State var phones=[String:String]()
    @State var titles=[String:String]()
    @State var workspaceCache=[String:(Int64,[Pin])]()
    @State var foreground=false
    @State var scanning = false
    @State var connecting = false
    @State var workspace:Pin?
    @State var copied = false
    @State var offer:Offer?
    @State var prompt:Prompt?
    @State var remove:Pin?
    @State var name = ""
    @State var secret = ""
    @State var status = ""
    @State var waiting = ""
    @State var busy = false
    @State var now = clockMS
    @State var pollTime:Int64 = 0
    var pins:[Pin] { (try? JSONDecoder().decode([Pin].self,from:stored)) ?? [] }

    var body:some View {
        ZStack {
            canvasColor.ignoresSafeArea()
            if phase != .background {
                ScrollView {
                    VStack(alignment:.leading,spacing:20) {
                        HStack {
                            Image("jadaptive-logo").resizable().scaledToFit().frame(width:120)
                            Spacer()
                            if let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String,
                               let build = Bundle.main.infoDictionary?["CFBundleVersion"] as? String {
                                Text("v\(version) (\(build))").font(.caption).foregroundStyle(.secondary)
                            }
                        }
                        Text("Secure Relay").font(.largeTitle.bold())
                        if !status.isEmpty { Text(status).foregroundStyle(.secondary) }
                        if busy { ProgressView().tint(emerald) }
                        if let o = offer { pairing(o) }
                        else if let p = prompt { response(p) }
                        else if connecting { connection }
                        else { overview }
                    }.padding(22).frame(maxWidth:640)
                }
            }
            if phase != .active {
                canvasColor.ignoresSafeArea()
                Image(systemName:"lock.shield").font(.largeTitle).foregroundStyle(emerald)
            }
        }
        .onChange(of:phase,initial:true) { _,value in
            foreground = value == .active
            if value == .background { secret=""; prompt=nil }
            if value == .active { pollTime=0; workspaceCache.removeAll() }
        }
        .task {
            while !Task.isCancelled {
                now=clockMS
                if let p=prompt,p.exp<=now {prompt=nil; secret=""; status="Request expired."}
                if foreground && prompt==nil && offer==nil && !busy && !connecting && !scanning && now>=pollTime {
                    pollTime=now+Int64(max(5,pins.count*3))*1000
                    Task { await poll() }
                }
                try? await Task.sleep(for:.seconds(1))
            }
        }
        .sheet(isPresented:$scanning) {
            Scanner { raw in
                scanning=false
                guard let raw else { return }
                do { offer=try Offer(raw); connecting=false; name=""; status="" }
                catch { status="Invalid or expired Secure Relay code." }
            }.ignoresSafeArea()
        }
        .confirmationDialog("Remove this application?",isPresented:Binding(get:{remove != nil},set:{if !$0 {remove=nil}}),
                            titleVisibility:.visible,presenting:remove) { p in
            Button("Remove \(p.name)",role:.destructive) { Task { await forget(p) } }
        } message: { p in Text(p.origin+"\nThis device will need to pair again.") }
    }
    var connectionOptions:some View {
        card {
            Text("Connect to relay").font(.title2.bold())
            Text("For Command Bridge, connect to the relay hosted by Jadaptive.").foregroundStyle(.secondary)
            primary("Jadaptive hosted relay","cloud") {
                do {
                    let seed=Pin(channel:nonce(),origin:Transport.cloud,sign:"",box:"",grant:"workspace",name:"")
                    let c=try Vault.create(seed)
                    deviceName=String(UIDevice.current.name.prefix(48))
                    workspace=Pin(channel:seed.channel,origin:seed.origin,sign:c.sign,box:c.box,
                        grant:"workspace",name:deviceName)
                    status=""
                } catch { status="Could not create workspace keys." }
            }
            Divider()
            Text("Have a pairing QR code? Scan it to connect directly.").foregroundStyle(.secondary)
            Button {
                Task {
                    if await AVCaptureDevice.requestAccess(for:.video) { scanning=true }
                    else { status="Allow camera access in Settings to scan a pairing code." }
                }
            } label: { Label("Scan pairing code",systemImage:"qrcode.viewfinder") }
        }
    }
    @ViewBuilder var connection:some View {
        Button {
            if let p=workspace {
                if !pins.contains(where:{$0.id==p.id}) { Vault.remove(p) }
                workspace=nil
            } else { connecting=false }
            copied=false; status=""
        } label: { Label("Back",systemImage:"chevron.left") }
        if let p=workspace {
            let code=String(p.sign.dropFirst(50).prefix(12))
            card {
                Text("Connect to Jadaptive").font(.title2.bold())
                TextField("Phone name",text:$deviceName).textFieldStyle(.roundedBorder)
                    .accessibilityLabel("Phone name")
                Text("This name will appear in Activation.").foregroundStyle(.secondary)
                label("Workspace code")
                Button {
                    UIPasteboard.general.setItems([["public.utf8-plain-text":code]],
                        options:[.localOnly:true,.expirationDate:Date().addingTimeInterval(300)])
                    copied=true
                } label: {
                    HStack {
                        Text(verbatim:code).font(.system(.title3,design:.monospaced).bold())
                        Spacer()
                        Image(systemName:copied ? "checkmark":"doc.on.doc")
                    }.padding(12).background(canvasColor,in:RoundedRectangle(cornerRadius:10))
                }.accessibilityLabel("Copy workspace code, "+code)
                Text(copied ? "Code copied." : "Tap the code to copy it.")
                Text("Tap Next to open Activation. Sign in if asked, select your workspace, paste the code and tap Connect phone.").foregroundStyle(.secondary)
                primary("Next","arrow.right") {
                    do {
                        var named=p
                        named.name=deviceName.trimmingCharacters(in:.whitespacesAndNewlines)
                        let packet=try Vault.load(p).packet("enrol-device",["aud":Transport.authority,
                            "deviceName":named.name,"exp":clockMS+300000])
                        guard let url=URL(string:Transport.authority+"/customer/relay#"+packet) else {throw RelayError.invalid}
                        stored=try JSONEncoder().encode(pins.filter{$0.id != p.id}+[named])
                        openURL(url) { accepted in
                            if accepted { connecting=false; workspace=nil; copied=false }
                            else { status="Cannot open Activation." }
                        }
                    } catch { status="Cannot open Activation." }
                }.disabled(deviceName.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty || deviceName.utf16.count>48)
            }
        } else { connectionOptions }
    }
    @ViewBuilder var overview:some View {
        card {
            Image(systemName:pins.isEmpty ? "qrcode.viewfinder":"checkmark.shield").font(.system(size:42)).foregroundStyle(emerald)
            Text(pins.isEmpty ? "Pair your first application":"No pending requests").font(.title2.bold())
            Text(pins.isEmpty ? "Connect this phone to receive approval and input requests." :
                "Connection status is shown below.").foregroundStyle(.secondary)
            primary("Connect to relay","link") { status=""; connecting=true }
        }
        if !pins.isEmpty { label("Connections") }
        ForEach(pins) { p in
            card {
                if p.grant=="workspace" {
                    let state=states[p.id] ?? "Checking registration…"
                    let phone=p.name.hasPrefix("Workspace · ") ? UIDevice.current.name : p.name
                    Text(titles[p.id] ?? "Command Bridge").font(.headline)
                    Text(phones[p.id] ?? phone).foregroundStyle(.secondary)
                    Text(state).foregroundStyle(state.hasPrefix("Connected") ? emerald : Color.secondary)
                    if state=="Registration not confirmed" {
                        Text("Finish setup in Activation. If you removed this phone, choose Connect to relay for a new code.")
                        Button("Workspace setup") {
                            deviceName=phone; status=""; workspace=p; copied=false; connecting=true
                        }.disabled(busy)
                    }
                    Text("Remove the registration in Activation before deleting it here.").foregroundStyle(.secondary)
                } else {
                    Text(p.name).font(.headline)
                    Text(p.origin).foregroundStyle(.secondary)
                    Text("Access · "+p.grant)
                }
                Button("Remove",role:.destructive){ remove=p }.disabled(busy)
            }
        }
    }
    func pairing(_ o:Offer) -> some View {
        card {
            label("New connection")
            Text(o.pin.origin).font(.headline)
            Text("Requested access · "+o.pin.grant)
            if waiting.isEmpty {
                Text("Source signing key").foregroundStyle(.secondary)
                Text(o.pin.sign).font(.system(.caption,design:.monospaced))
                TextField("Local name",text:$name).textFieldStyle(.roundedBorder)
                primary("Allow and pair","link") { Task { await pair(o) } }
                    .disabled(now>=o.exp || name.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty)
            } else {
                Text("Compare this device key on the source and confirm there.")
                Text(waiting).font(.system(.caption,design:.monospaced))
            }
            Button("Dismiss"){ offer=nil }.disabled(busy)
        }
    }
    func response(_ p:Prompt) -> some View {
        card {
            label(p.kind=="input" ? "Confidential input":"Approval")
            Text(p.pin.name).font(.title2.bold())
            Text(p.pin.origin).foregroundStyle(.secondary)
            if let help = URL(string:"https://jadaptive.com/secure-relay") {
                Link("What is this?",destination:help)
            }
            ForEach(p.rows.indices,id:\.self) { i in PromptDetail(row:p.rows[i]) }.id(p.id)
            Text("Expires in \(max(0,(p.exp-now)/1000))s").foregroundStyle(.secondary)
            if p.kind=="input" { SecureField("Private response",text:$secret).textFieldStyle(.roundedBorder) }
            primary(p.kind=="input" ? "Send securely":"Approve","lock.fill") { Task { await answer(p,positive:true) } }
                .disabled(p.kind=="input" && (secret.isEmpty || secret.count>512))
            Button(p.kind=="input" ? "Cancel input":"Deny",role:.destructive) {
                Task { await answer(p,positive:false) }
            }.disabled(busy)
        }
    }
    func card<Content:View>(@ViewBuilder content:()->Content) -> some View {
        VStack(alignment:.leading,spacing:15,content:content)
            .padding(20).frame(maxWidth:.infinity,alignment:.leading).background(panel,in:RoundedRectangle(cornerRadius:20))
    }
    func label(_ text:String)->some View {
        Text(text.uppercased()).font(.caption.bold()).tracking(1.5).foregroundStyle(emerald)
    }
    func primary(_ title:String,_ icon:String,_ action:@escaping ()->Void)->some View {
        Button(action:action){Label(title,systemImage:icon).font(.headline).frame(maxWidth:.infinity).padding(.vertical,6)}
            .buttonStyle(.borderedProminent).foregroundStyle(canvasColor).disabled(busy)
    }
    func pair(_ o:Offer) async {
        guard !busy else{return}
        busy=true; status=""
        defer {busy=false; waiting=""}
        var p=o.pin
        p.name=String(name.prefix(40))
        guard !pins.contains(where:{$0.id==p.id}) else {status="Already paired.";return}
        var created=false
        do {
            let c=try Vault.create(p)
            created=true
            waiting=c.sign
            let claim=try c.claim(o)
            _=try await Transport.post(p,claim)
            while clockMS<o.exp {
                try await Task.sleep(for:.seconds(3))
                do {
                    if let packet=try await Transport.post(p,c.packet("accepted")) {
                        try c.confirm(packet,claim:claim,exp:o.exp)
                        stored=try JSONEncoder().encode(pins+[p])
                        offer=nil; status="Paired with "+p.name
                        return
                    }
                } catch RelayError.denied {continue}
            }
            throw RelayError.invalid
        } catch {
            if created {Vault.remove(p)}
            status="Pairing failed. Request a fresh code."
        }
    }
    func owner(_ p:Pin) -> Pin? {
        pins.first { root in root==p || (root.grant=="workspace" && workspaceCache[root.id]?.1.contains(p)==true) }
    }
    func client(_ p:Pin) throws -> Client {
        guard let root=owner(p) else {throw RelayError.invalid}
        let keys=try Vault.load(root)
        return Client(pin:p,signing:keys.signing,encryption:keys.encryption)
    }
    func poll() async {
        var targets=[Pin]()
        for root in pins {
            if root.grant != "workspace" { targets.append(root);continue }
            do {
                if (workspaceCache[root.id]?.0 ?? 0)<=clockMS {
                    let (title,device,nodes)=try await Transport.resolve(root)
                    phones[root.id]=device
                    titles[root.id]=title
                    workspaceCache[root.id]=(clockMS+30000,nodes)
                }
                let nodes=workspaceCache[root.id]?.1 ?? []
                states[root.id]=nodes.isEmpty ? "Registered · No nodes assigned" :
                    (nodes.count==1 ? "Connected · 1 node" : "Connected · \(nodes.count) nodes")
                targets += nodes
            } catch RelayError.denied { states[root.id]="Registration not confirmed" }
            catch Transport.ConnectionError.relay { states[root.id]="Registered · Relay unavailable" }
            catch { states[root.id]="Cannot check registration" }
        }
        for p in targets {
            guard foreground && !connecting && !scanning && !busy && offer==nil && prompt==nil else{return}
            do {
                let c=try client(p)
                if let packet=try await Transport.post(p,c.packet("poll")) {
                    let t=try c.open(packet)
                    guard owner(p) != nil,foreground,!connecting && !scanning,!busy,offer==nil,prompt==nil,Vault.available(t) else {continue}
                    status=""; prompt=t
                }
            } catch {
                if let root=owner(p),root.grant=="workspace" {
                    states[root.id]="Registered · Cannot reach a node"
                } else { status="Cannot reach or verify "+p.name+". If keys were lost, remove and pair again." }
            }
        }
    }
    func answer(_ p:Prompt,positive:Bool) async {
        guard !busy else{return}
        busy=true;status=""
        defer { busy=false; secret="" }
        if positive {
            let ok=try? await LAContext().evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics,
                localizedReason:"Confirm your response to "+p.pin.name)
            guard ok==true else {status="Biometric verification required.";return}
        }
        guard prompt?.id==p.id,clockMS<p.exp else{return}
        prompt=nil
        do {
            let c=try client(p.pin)
            var value:Any=positive
            if p.kind=="input" { if positive { value=secret } else {value=NSNull()} }
            let packet=try c.answer(p,value:value)
            try require(Vault.available(p,submit:true))
            secret=""
            _=try await Transport.post(p.pin,packet)
            status="Response sent."
        } catch { status="Could not confirm delivery. Request a new interaction." }
    }
    func forget(_ p:Pin) async {
        busy=true; status=""
        defer {busy=false}
        do {
            stored=try JSONEncoder().encode(pins.filter{$0.id != p.id})
            defer {Vault.remove(p)}
            if p.grant != "workspace" { _=try await Transport.post(p,Vault.load(p).packet("revoke")) }
        } catch { status="Removed locally. Revoke the channel at the relay too." }
    }
}

private struct PromptDetail:View {
    let row:Detail
    @State private var expanded=false
    @State private var height:CGFloat=0
    @ScaledMetric private var limit:CGFloat=152
    var body:some View {
        if row.type.hasSuffix("-alert") {
            let color:Color = row.type=="warning-alert" ? .orange : row.type=="error-alert" ? .red : .cyan
            let prefix="SECURITY WARNING: "
            let warning=row.type=="warning-alert" && row.label==nil && row.text.hasPrefix(prefix)
            let title=row.label ?? (row.type=="warning-alert" ? "Warning" : row.type=="error-alert" ? "Error" : "Information")
            VStack(alignment:.leading,spacing:5) {
                Text(verbatim:warning ? "Security warning" : title).bold().foregroundStyle(color)
                Text(verbatim:warning ? String(row.text.dropFirst(prefix.count)) : row.text)
            }.padding(14).frame(maxWidth:.infinity,alignment:.leading)
                .background(color.opacity(0.08),in:RoundedRectangle(cornerRadius:12))
                .overlay(RoundedRectangle(cornerRadius:12).stroke(color.opacity(0.4)))
        } else {
            VStack(alignment:.leading,spacing:5) {
                if let name=row.label {Text(verbatim:name).font(.caption.bold()).foregroundStyle(.secondary)}
                switch row.type {
                case "command":
                    Text(verbatim:row.text).font(.system(.footnote,design:.monospaced))
                        .fixedSize(horizontal:false,vertical:true)
                        .background(GeometryReader { proxy in
                            Color.clear.onAppear {height=proxy.size.height}
                                .onChange(of:proxy.size.height) { height=$0 }
                        })
                        .frame(maxWidth:.infinity,maxHeight:expanded ? nil : limit,alignment:.topLeading)
                        .clipped().padding(12).background(canvasColor,in:RoundedRectangle(cornerRadius:10))
                    if height>limit {
                        Button(expanded ? "Show less" : "Show full command") {expanded.toggle()}
                            .font(.subheadline.bold()).padding(.vertical,6)
                    }
                case "strong": Text(verbatim:row.text).bold()
                case "fingerprint": Text(verbatim:row.text).font(.system(.footnote,design:.monospaced))
                default: Text(verbatim:row.text)
                }
            }
        }
    }
}
