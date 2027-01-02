// SPDX-License-Identifier: GPL-3.0-only
import SwiftUI
import UIKit
import LocalAuthentication
import AVFoundation

let emerald = Color(red:0.28,green:0.87,blue:0.67)
let canvasColor = Color(red:0.063,green:0.075,blue:0.08)
let panel = Color(red:0.11,green:0.134,blue:0.138)

@main struct SecureRelay:App {
    #if canImport(FirebaseMessaging)
    @UIApplicationDelegateAdaptor(HostedPush.self) private var push
    #endif
    var body:some Scene { WindowGroup { Home().preferredColorScheme(.dark).tint(emerald) } }
}

enum LinkState:String {
    case checking="Checking connection…", connected="Connected", empty="Registered"
    case setup="Finish setup", unavailable="Relay unavailable", unknown="Unable to verify connection"
    case partial="Node unavailable"
}
struct Home:View {
    #if canImport(FirebaseMessaging)
    @EnvironmentObject private var push:HostedPush
    #endif
    @Environment(\.scenePhase) var phase
    @AppStorage("pins") var stored = Data()
    @Environment(\.openURL) var openURL
    @State var deviceName=""
    @State var states=[String:LinkState]()
    @State var polling=false
    @State var identities=[String:String]()
    @State var phones=[String:String]()
    @State var titles=[String:String]()
    @State var workspaceCache=[String:(Int64,[Pin])]()
    @State var foreground=false
    @State var scanning = false
    @State var connecting = false
    @State var workspace:Pin?
    @State var copied = false
    @State var offer:Offer?
    @AppStorage("dismissedRelayReminders") private var dismissedReminders = ""
    @State var prompt:Prompt?
    @State var remove:Pin?
    @State var name = ""
    @State var secret = ""
    @State var status = ""
    @State var waiting = ""
    @State var busy = false
    @State var now = clockMS
    @State private var linked:String?
    private func openLink(_ url:URL) {
        guard prompt==nil, offer==nil, !busy, !connecting, !scanning else {
            status="Finish the current action, then open the link again."
            return
        }
        let prefix="https://activation.jadaptive.com/relay/request#"
        let id=url.fragment ?? ""
        let valid = id.range(of:"^[A-Za-z0-9_-]{43}([.][A-Za-z0-9_-]{43})?$",options:.regularExpression) != nil
        linked = url.absoluteString==prefix+id && valid ? String(id.prefix(43)) : ""
        pollTime=0
    }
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
                        HStack {
                            Text("Secure Relay").font(.largeTitle.bold())
                            Spacer()
                            if prompt != nil, let help=URL(string:"https://jadaptive.com/secure-relay") {
                                Link("What is this?",destination:help).font(.caption).tint(.secondary).frame(minHeight:44)
                            } else if !pins.isEmpty && !connecting && offer==nil && prompt==nil {
                                Menu {
                                    if !dismissedReminders.isEmpty {
                                        Button("Reset security reminders") { dismissedReminders="" }
                                    }
                                    Button { status=""; connecting=true } label: {
                                        Label("Connect another relay",systemImage:"plus")
                                    }
                                } label: {
                                    Image(systemName:"line.3.horizontal").font(.title2).foregroundStyle(.white)
                                        .frame(width:44,height:44)
                                }.accessibilityLabel("Relay menu")
                            }
                        }
                        if !status.isEmpty { Text(status).foregroundStyle(.secondary) }
                        if busy { ProgressView().tint(emerald) }
                        if let o = offer { pairing(o) }
                        else if let p = prompt { response(p) }
                        else if connecting { connection }
                        else {
                            if linked != nil {
                                Text("This request isn't available yet. It may have expired, be queued or belong to another account.")
                                Button("Show all requests") { linked=nil; pollTime=0 }
                            }
                            overview
                        }
                    }.padding(22).frame(maxWidth:640)
                }
            }
            if phase != .active {
                canvasColor.ignoresSafeArea()
                Image(systemName:"lock.shield").font(.largeTitle).foregroundStyle(emerald)
            }
        }
        #if canImport(FirebaseMessaging)
        .task(id:"\(foreground)-\(push.revision)-\(pins.map(\.id))") {
            if foreground { await push.sync(pins) }
        }
        .onChange(of:push.wake) {
            if prompt == nil { linked=nil }
            workspaceCache.removeAll()
            pollTime=0
        }
        #endif
        .onOpenURL { openLink($0) }
        .onContinueUserActivity(NSUserActivityTypeBrowsingWeb) { activity in
            if let url=activity.webpageURL { openLink(url) }
        }
        .onChange(of:phase,initial:true) { _,value in
            foreground = value == .active
            if value == .background { secret=""; prompt=nil }
            if value == .active { pollTime=0; states.removeAll(); workspaceCache.removeAll() }
        }
        .task {
            while !Task.isCancelled {
                now=clockMS
                if let p=prompt,p.exp<=now {prompt=nil; secret=""; status="Request expired."}
                if !polling && foreground && prompt==nil && offer==nil && !busy && !connecting && !scanning && now>=pollTime {
                    pollTime=now+Int64(max(5,pins.count*3))*1000
                    Task { await poll() }
                }
                try? await Task.sleep(for:.seconds(1))
            }
        }
        .task(id:prompt?.id) {
            guard let p=prompt else {return}
            while !Task.isCancelled {
                do {
                    try await Task.sleep(for:.seconds(4))
                    guard foreground && !busy else {continue}
                    let packet=try client(p.pin).packet("poll",["request":p.id])
                    if try await Transport.post(p.pin,packet)==nil, prompt?.id==p.id, !busy {
                        prompt=nil
                        secret=""
                        status="This request was answered or closed elsewhere."
                        return
                    }
                } catch { continue }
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
        .confirmationDialog("Remove this connection?",isPresented:Binding(get:{remove != nil},set:{if !$0 {remove=nil}}),
                            titleVisibility:.visible,presenting:remove) { p in
            Button("Remove connection",role:.destructive) { Task { await forget(p) } }
        } message: { p in
            Text(p.grant=="workspace" ? "Remove the registration in Activation first. Removing it here deletes this phone’s local keys."
                : p.origin+"\nThis device will need to pair again.")
        }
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
        if pins.isEmpty {
            card {
                Image(systemName:"qrcode.viewfinder").font(.system(size:42)).foregroundStyle(emerald)
                Text("Connect your first relay").font(.title2.bold())
                Text("Connect this phone to receive approval and input requests.").foregroundStyle(.secondary)
                primary("Connect to relay","link") { status=""; connecting=true }
            }
        } else {
            ForEach(pins) { p in relayCard(p) }
            #if canImport(FirebaseMessaging)
            if pins.contains(where:HostedPush.hosted) {
                card { HostedAlerts(push:push) }
            }
            #endif
            if linked==nil && pins.allSatisfy({ states[$0.id] == .connected }) {
                Label("No pending requests",systemImage:"tray").foregroundStyle(.secondary)
            }
        }
    }
    func relayCard(_ p:Pin) -> some View {
        let state=states[p.id] ?? .checking
        let hosted=p.grant=="workspace"
        let ready=state == .connected || state == .empty
        let phone=p.name.hasPrefix("Workspace · ") ? UIDevice.current.name : p.name
        let names=workspaceCache[p.id]?.1.map(\.name) ?? []
        return card {
            HStack {
                Label(state.rawValue,systemImage:ready ? "checkmark.shield.fill" :
                    (state == .checking ? "arrow.triangle.2.circlepath" : "info.circle"))
                    .font(.headline).foregroundStyle(ready ? emerald : (state == .checking ? Color.secondary : Color.orange))
                Spacer()
                Menu {
                    Button("Remove connection",role:.destructive) { remove=p }
                } label: {
                    Image(systemName:"ellipsis").foregroundStyle(.secondary).frame(width:44,height:44)
                }.accessibilityLabel("Connection options").disabled(busy)
            }
            Text(hosted ? (titles[p.id] ?? "Command Bridge") : p.name).font(.title2.bold())
            if hosted {
                Group {
                    switch state {
                    case .connected:
                        if names.count==1,let name=names.first {
                            Text(name=="Command Bridge" ? "1 node" : "Node · "+name)
                        } else {
                            Text("\(names.count) nodes · "+names.prefix(3).joined(separator:", ")+(names.count>3 ? "…" : ""))
                        }
                    case .empty: Text("No nodes assigned")
                    case .setup: Text("Confirm this phone in Activation. If you removed it, use the menu to connect a new relay.")
                    case .partial,.unavailable: Text("Phone registered. Retrying automatically.")
                    case .unknown: Text("Retrying automatically.")
                    case .checking: EmptyView()
                    }
                }.foregroundStyle(.secondary)
                Divider()
                if let identity=identities[p.id],!identity.isEmpty,state != .setup,state != .checking {
                    Label(identity,systemImage:"person").accessibilityLabel("Registered as "+identity)
                }
                Label(phones[p.id] ?? phone,systemImage:"iphone").foregroundStyle(.secondary)
                if state == .setup {
                    primary("Finish setup","link") {
                        deviceName=phone; status=""; workspace=p; copied=false; connecting=true
                    }
                }
            } else {
                Text(p.origin).foregroundStyle(.secondary)
                Text("Access · "+p.grant).foregroundStyle(.secondary)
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
            label(p.wizard != nil && p.kind=="input" ? "Secure form" : p.kind=="input" ? "Confidential input":"Approval")
            if p.pin.origin != Transport.cloud || p.rows.first?.label != "Request from" ||
                p.rows.first?.text.hasSuffix(" via "+p.pin.name) != true {
                Text(p.pin.name).font(.title2.bold())
                Text(p.pin.origin).foregroundStyle(.secondary)
            }
            let key=(p.pin.origin+"|"+p.pin.sign).digest
            ForEach(p.rows.indices,id:\.self) { i in
                let row=p.rows[i]
                if p.kind=="input" && row.type=="warning-alert" && row.label==nil &&
                    row.text=="SECURITY WARNING: The command can read and disclose your input. Verify the destination and command before continuing. Client-supplied descriptions and links may be misleading." {
                    if !dismissedReminders.contains("|"+key+"|") {
                        PromptDetail(row:row)
                        Button("Don’t show this reminder again") { dismissedReminders+="|"+key+"|" }.font(.caption)
                    }
                } else { PromptDetail(row:row) }
            }.id(p.id)
            let seconds=max(0,(p.exp-now+999)/1000)
            Text("Expires in \(seconds/60)m \(seconds%60)s").font(.caption).foregroundStyle(.secondary)
            if let wizard=p.wizard {
                WizardView(schema:wizard) { value in
                    Task { await answer(p,positive:!(value is NSNull) && (value as? String) != "block",choice:value) }
                }.id(p.id).disabled(busy)
                Button("Cancel request") { Task { await answer(p,positive:false,choice:NSNull()) } }.disabled(busy)
            } else {
            if p.kind=="input" { SecureField("Private response",text:$secret).textFieldStyle(.roundedBorder) }
            primary(p.kind=="input" ? "Send securely":"Approve","lock.fill") { Task { await answer(p,positive:true) } }
                .disabled(p.kind=="input" && (secret.isEmpty || secret.count>512))
            Button(p.kind=="input" ? "Cancel input":"Deny",role:.destructive) {
                Task { await answer(p,positive:false) }
            }.disabled(busy)
            }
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
        guard !polling else {return}
        polling=true
        defer { polling=false }
        var checked=[String:LinkState]()
        var targets=[Pin]()
        let snapshot=pins
        for root in snapshot {
            if root.grant != "workspace" { targets.append(root);continue }
            do {
                if (workspaceCache[root.id]?.0 ?? 0)<=clockMS {
                    let (title,device,identity,nodes)=try await Transport.resolve(root)
                    identities[root.id]=identity
                    phones[root.id]=device
                    titles[root.id]=title
                    workspaceCache[root.id]=(clockMS+30000,nodes)
                }
                let nodes=workspaceCache[root.id]?.1 ?? []
                checked[root.id]=nodes.isEmpty ? .empty : .connected
                targets += nodes
            } catch RelayError.denied { checked[root.id] = .setup }
            catch Transport.ConnectionError.relay { checked[root.id] = .unavailable }
            catch { checked[root.id] = .unknown }
        }
        for p in targets {
            guard foreground && !connecting && !scanning && !busy && offer==nil && prompt==nil else{return}
            do {
                let c=try client(p)
                if let linked, (linked.isEmpty || owner(p)?.grant != "workspace") { continue }
                let fields:Object = linked.map { ["request":$0] } ?? [:]
                if let packet=try await Transport.post(p,c.packet("poll",fields)) {
                    let t=try c.open(packet)
                    guard owner(p) != nil,foreground,!connecting && !scanning,!busy,offer==nil,prompt==nil,Vault.available(t) else {continue}
                    if let linked, (linked != t.id || owner(p)?.grant != "workspace") { continue }
                    linked=nil
                    status=""; prompt=t
                }
            } catch {
                if let root=owner(p),root.grant=="workspace" {
                    checked[root.id] = .partial
                } else { checked[p.id] = .unavailable }
            }
        }
        guard foreground, prompt==nil, offer==nil, snapshot==pins else { return }
        for p in pins where p.grant != "workspace" {
            if checked[p.id]==nil { checked[p.id] = .connected }
        }
        states=checked
    }
    func answer(_ p:Prompt,positive:Bool,choice:Any?=nil) async {
        guard !busy else{return}
        busy=true;status=""
        defer { busy=false; secret="" }
        if positive {
            let context = LAContext()
            let policy = LAPolicy.deviceOwnerAuthenticationWithBiometrics
            context.localizedFallbackTitle = ""
            var error: NSError?
            if context.canEvaluatePolicy(policy, error:&error) {
                let ok = try? await context.evaluatePolicy(policy,
                    localizedReason:"Confirm your response to "+p.pin.name)
                guard ok == true else {
                    status="Biometric verification cancelled or unsuccessful. Response not sent."
                    return
                }
            } else {
                // Never treat lockout, cancellation or unknown errors as absent enrolment.
                switch (error as? LAError)?.code {
                case .biometryNotAvailable, .biometryNotEnrolled, .passcodeNotSet: break
                default:
                    status="Biometric verification unavailable. Try again."
                    return
                }
            }
        }
        guard prompt?.id==p.id,clockMS<p.exp else{return}
        prompt=nil
        do {
            let c=try client(p.pin)
            var value:Any=positive
            if let choice { value=choice }
            if p.kind=="input" && p.wizard==nil { if positive { value=secret } else {value=NSNull()} }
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
            #if canImport(FirebaseMessaging)
            try await push.remove(p)
            #endif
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

import WebKit

private struct WizardView: View {
    let schema:Object
    let finish:(Any)->Void
    @State private var height:CGFloat=120
    var body:some View {
        WizardPage(schema:schema,height:$height,finish:finish).frame(height:height)
    }
}

private struct WizardPage:UIViewRepresentable {
    let schema:Object
    @Binding var height:CGFloat
    let finish:(Any)->Void
    class Handler:NSObject,WKScriptMessageHandler,WKNavigationDelegate {
        var owner:WizardPage
        init(_ owner:WizardPage){ self.owner=owner }
        func userContentController(_ controller:WKUserContentController,didReceive message:WKScriptMessage) {
            guard message.frameInfo.isMainFrame, let raw=message.body as? String,
                  let data=raw.data(using:.utf8), let event=try? JSONSerialization.jsonObject(with:data) as? Object else{return}
            if let h=event["height"] as? Double {owner.height=CGFloat(max(40,min(h,100000)))}
            if let result=event["result"] {owner.finish(result)}
        }
        func webView(_ webView:WKWebView,decidePolicyFor navigationAction:WKNavigationAction,
                     decisionHandler:@escaping (WKNavigationActionPolicy)->Void) {
            decisionHandler(navigationAction.request.url?.absoluteString=="about:blank" ? .allow : .cancel)
        }
    }
    func makeCoordinator()->Handler { Handler(self) }
    func makeUIView(context:Context)->WKWebView {
        let config=WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.userContentController.add(context.coordinator,name:"relay")
        let view=WKWebView(frame:.zero,configuration:config)
        view.navigationDelegate=context.coordinator
        view.isOpaque=false
        view.scrollView.isScrollEnabled=false
        if let url=Bundle.main.url(forResource:"RelayForm",withExtension:"html"),
           let page=try? String(contentsOf:url,encoding:.utf8),
           let data=try? JSONSerialization.data(withJSONObject:["wizard":schema,"preview":false] as Object) {
            view.loadHTMLString(page.replacingOccurrences(of:"__RELAY_CONFIG__",with:data.base64EncodedString()),baseURL:nil)
        }
        return view
    }
    func updateUIView(_ view:WKWebView,context:Context) {context.coordinator.owner=self}
    static func dismantleUIView(_ view:WKWebView,coordinator:Handler) {
        view.configuration.userContentController.removeScriptMessageHandler(forName:"relay")
        view.stopLoading()
    }
}
