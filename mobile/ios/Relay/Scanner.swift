// SPDX-License-Identifier: GPL-3.0-only
import SwiftUI
import AVFoundation

struct Scanner:UIViewControllerRepresentable {
    let finish:(String?)->Void
    func makeUIViewController(context:Context)->Camera {
        let camera=Camera()
        camera.finish=finish
        return camera
    }
    func updateUIViewController(_ controller:Camera,context:Context){}
}
final class Camera:UIViewController,AVCaptureMetadataOutputObjectsDelegate {
    var finish:((String?)->Void)?
    let session=AVCaptureSession()
    let queue=DispatchQueue(label:"relay.camera")
    lazy var layer=AVCaptureVideoPreviewLayer(session:session)
    override func viewDidLoad(){
        super.viewDidLoad()
        let output=AVCaptureMetadataOutput()
        guard let camera=AVCaptureDevice.default(for:.video),
              let input=try? AVCaptureDeviceInput(device:camera), session.canAddInput(input) else {
            DispatchQueue.main.async{self.close()};return
        }
        session.addInput(input)
        guard session.canAddOutput(output) else { DispatchQueue.main.async{self.close()}; return }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self,queue:.main)
        output.metadataObjectTypes=[.qr]
        layer.videoGravity = .resizeAspectFill
        view.layer.addSublayer(layer)
        let button=UIButton(type:.system)
        button.configuration = .filled()
        button.setTitle("Cancel scan",for:.normal)
        button.addTarget(self,action:#selector(close),for:.touchUpInside)
        button.translatesAutoresizingMaskIntoConstraints=false
        view.addSubview(button)
        NSLayoutConstraint.activate([button.centerXAnchor.constraint(equalTo:view.centerXAnchor),
            button.bottomAnchor.constraint(equalTo:view.safeAreaLayoutGuide.bottomAnchor,constant:-32)])
        queue.async{self.session.startRunning()}
    }
    override func viewDidLayoutSubviews(){super.viewDidLayoutSubviews();layer.frame=view.bounds}
    override func viewWillDisappear(_ animated:Bool){
        super.viewWillDisappear(animated);queue.async{self.session.stopRunning()}
    }
    @objc func close(){finish?(nil);finish=nil}
    func metadataOutput(_ output:AVCaptureMetadataOutput,didOutput metadataObjects:[AVMetadataObject],
                        from connection:AVCaptureConnection){
        if let s=(metadataObjects.first as? AVMetadataMachineReadableCodeObject)?.stringValue {
            finish?(s); finish=nil
        }
    }
}
