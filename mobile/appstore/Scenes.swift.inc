// SPDX-License-Identifier: GPL-3.0-only
#if targetEnvironment(simulator)
extension Home {
    func showStoreScene() {
        let scene = ProcessInfo.processInfo.environment["RELAY_SCENE"]!
        func pin(_ name:String, _ grant:String = "both") -> Pin {
            Pin(channel:name,origin:Transport.cloud,sign:"sample",box:"sample",grant:grant,name:name)
        }
        let node = pin("Operations")
        let source = Detail("strong","ChatGPT via Operations","Request from")
        let destination = Detail("text","deploy@web.example.org","Destination")
        func request(_ rows:[Detail], review:String? = nil, kind:String = "approval") -> Prompt {
            Prompt(rows:[source,destination]+rows,pin:node,id:scene,kind:kind,text:"",
                   exp:now+258000,review:review)
        }
        switch scene {
        case "01-command":
            prompt=request([Detail("command","sudo systemctl restart nginx","Command"),
                            Detail("warning-alert","Active connections may close.","Service restart")],
                           review:"ci-review")
        case "02-input":
            prompt=request([Detail("command","sudo nginx -t","Command"),
                            Detail("strong","Enter your sudo password.","Prompt")],kind:"input")
            secret="example-only"
        case "03-host":
            prompt=request([Detail("info-alert","Check the fingerprint with a trusted source before connecting.","New SSH host"),
                            Detail("fingerprint","SHA256:Qy4r8Lw1iR6B2aY3rD4vZt8uJc7nPq5hXs0kF9eVmDA","ED25519 host key")])
        case "04-rule":
            prompt=request([Detail("command","systemctl status nginx","Command"),
                            Detail("strong","Where should this approval apply?")],review:"ci-allow")
        case "05-workspace":
            let device = UIDevice.current.userInterfaceIdiom == .pad ? "iPad Pro" : "iPhone 16 Pro"
            let root = pin(device,"workspace")
            states[root.id] = .connected
            titles[root.id] = "Engineering"
            identities[root.id] = "alex@example.org"
            phones[root.id] = device
            workspaceCache[root.id] = (now+300000,[node,pin("Staging")])
            stored = try! JSONEncoder().encode([root])
        case "06-connect": connecting = true
        default: fatalError("Unknown screenshot scene")
        }
    }
}
#else
#error("App Store fixtures are simulator-only")
#endif
