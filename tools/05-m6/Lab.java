package org.velox.medialab;

import android.app.Activity;
import android.content.pm.PackageManager;
import android.graphics.*;
import android.hardware.camera2.*;
import android.media.*;
import android.net.*;
import android.os.*;
import android.util.Size;
import android.view.*;
import android.widget.*;
import java.io.*;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicReference;

/** One visible USB pairing. No Internet, microphone or storage permission. */
public final class Lab extends Activity {
    private volatile boolean running;
    private volatile LocalServerSocket server;
    private volatile LocalSocket channel;
    private volatile AudioTrack track;
    private volatile boolean audible, ready;
    private volatile int count;
    private String mode;
    private TextView status;
    private Button action;
    private SurfaceView preview;
    private CameraDevice camera;
    private CameraCaptureSession capture;
    private ImageReader reader;
    private int orientation;
    private final AtomicReference<byte[]> photo=new AtomicReference<>();

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        mode=getIntent().getStringExtra("mode");
        if(mode==null || !mode.matches("audio|network|camera|permission")){finish();return;}
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON|WindowManager.LayoutParams.FLAG_SECURE);
        LinearLayout root=new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(56,160,56,150);
        status=new TextView(this);
        status.setTextSize(20);
        status.setText("Velox M6 · "+mode+"\n等待 USB 配对");
        root.addView(status);
        preview=new SurfaceView(this);
        root.addView(preview,new LinearLayout.LayoutParams(-1,0,1));
        action=new Button(this);
        action.setEnabled(false);
        action.setText("等待授权");
        root.addView(action);
        Button end=new Button(this);
        end.setText("停止并断开");
        end.setOnClickListener(v->finish());
        root.addView(end);
        setContentView(root);
        if(mode.equals("permission")){
            status.setText("只拍测试卡。授权后仍需在两端确认才能拍摄。");
            action.setText("申请相机权限");
            action.setEnabled(true);
            action.setOnClickListener(v->requestPermissions(new String[]{android.Manifest.permission.CAMERA},1));
            return;
        }
        action.setOnClickListener(v->{
            action.setEnabled(false);
            if(mode.equals("audio")){audible=true;status.setText("已允许本轮低音量测试");}
            if(mode.equals("camera")){
                if(camera==null)openCamera();else snap();
            }
        });
    }
    @Override public void onRequestPermissionsResult(int r,String[] p,int[] g){
        super.onRequestPermissionsResult(r,p,g);finish();
    }
    @Override public void onResume(){
        super.onResume();
        if(!mode.equals("permission")&&!running){
            running=true;
            new Thread(this::serve).start();
        }
    }
    @Override public void onPause(){
        if(!mode.equals("permission")){stopLab();finish();}
        super.onPause();
    }
    private synchronized void stopLab(){
        running=false; audible=false; ready=false;
        try{if(channel!=null)channel.close();}catch(IOException ignored){}
        try{if(server!=null)server.close();}catch(IOException ignored){}
        if(capture!=null)capture.close();
        if(camera!=null)camera.close();
        if(reader!=null)reader.close();
        photo.set(null);
        AudioTrack a=track;
        try{if(a!=null)a.pause();}catch(IllegalStateException ignored){}
    }
    private void show(String text,String button){
        runOnUiThread(()->{
            if(!running)return;
            status.setText("Velox M6 · "+mode+"\n"+text);
            action.setEnabled(button!=null);
            action.setText(button==null?"已连接":button);
        });
    }
    private byte[] link(){
        ConnectivityManager cm=getSystemService(ConnectivityManager.class);
        NetworkCapabilities c=cm.getNetworkCapabilities(cm.getActiveNetwork());
        int kind=c==null?0:c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)?1:
            c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)?2:3;
        int validated=c!=null&&c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)?1:0;
        return new byte[]{(byte)kind,(byte)validated};
    }
    private byte[] play(byte[] data,boolean silent)throws Exception{
        if(!silent&&(!audible||count>=10))throw new IOException();
        AudioTrack a=new AudioTrack.Builder()
            .setAudioAttributes(new AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_MEDIA).build())
            .setAudioFormat(new AudioFormat.Builder().setSampleRate(48000)
                .setEncoding(AudioFormat.ENCODING_PCM_16BIT).setChannelMask(AudioFormat.CHANNEL_OUT_MONO).build())
            .setTransferMode(AudioTrack.MODE_STATIC).setBufferSizeInBytes(data.length).build();
        track=a;
        try{
            if(a.setVolume(silent?0f:.08f)!=AudioTrack.SUCCESS)throw new IOException();
            int written=a.write(data,0,data.length);
            if(written!=data.length||!running)throw new IOException();
            a.play();
            long until=SystemClock.elapsedRealtime()+2000;
            while(running&&a.getPlaybackHeadPosition()<written/2&&SystemClock.elapsedRealtime()<until)
                Thread.sleep(10);
            int frames=a.getPlaybackHeadPosition();
            AudioDeviceInfo route=a.getRoutedDevice();
            a.stop();
            if(!running||frames!=written/2||route==null)throw new IOException();
            if(silent)show("静音检查通过。请确认输出设备和音量。","允许本轮最多 10 段短音");
            else show("已停止 · "+(++count)+" / 10",null);
            return ByteBuffer.allocate(12).putInt(written/2).putInt(frames).putInt(route.getType()).array();
        }finally{track=null;a.release();}
    }
    private void serve(){
        try(LocalServerSocket listener=new LocalServerSocket("velox.media6")){
            server=listener;
            if(!running)return;
            try(LocalSocket s=listener.accept()){
                channel=s;
                if(!running||s.getPeerCredentials().getUid()!=2000)return;
                s.setSoTimeout(4000);
                DataInputStream in=new DataInputStream(s.getInputStream());
                DataOutputStream out=new DataOutputStream(s.getOutputStream());
                for(int seq=1;running&&seq<=7200;seq++){
                    if(in.readInt()!=seq)break;
                    int op=in.readUnsignedByte();
                    byte[] reply={};
                    if(op==0)reply=new byte[]{(byte)(audible||ready?1:0)};
                    else if(mode.equals("audio")&&op==1&&seq==1)reply=play(new byte[9600],true);
                    else if(mode.equals("audio")&&op==2){
                        byte[] b=new byte[96000];
                        in.readFully(b);
                        for(int i=0;i<b.length;i+=2)
                            if(b[i]!=0||b[i+1]!=(i%96<48?16:-16))throw new IOException();
                        reply=play(b,false);
                    }else if(mode.equals("network")&&op==3){
                        reply=link();
                        show("快照 "+(++count)+" · "+new String[]{"离线","Wi-Fi","蜂窝","其他"}[reply[0]]
                            +(reply[1]==1?" · 已验证":" · 未验证"),null);
                    }else if(mode.equals("camera")&&op==4){
                        if(camera==null)show("仅对准无个人信息的测试卡","打开后置取景");
                        else if(ready)show("请核对测试卡 · "+(count+1),"拍摄本张");
                    }else if(mode.equals("camera")&&op==5){
                        byte[] b=photo.getAndSet(null);
                        if(b!=null)reply=b;
                    }else break;
                    if(!running)break;
                    out.writeInt(seq);out.writeInt(reply.length);out.write(reply);out.flush();
                }
            }
        }catch(Exception ignored){}finally{runOnUiThread(()->{stopLab();finish();});}
    }
    private Size choose(Size[] options){
        return Arrays.stream(options).filter(s->s.getWidth()>=640&&s.getWidth()<=1920
            &&s.getWidth()*3==s.getHeight()*4)
            .min(java.util.Comparator.comparingInt(Size::getWidth)).orElseThrow();
    }
    private void openCamera(){
        try{
            if(checkSelfPermission(android.Manifest.permission.CAMERA)!=PackageManager.PERMISSION_GRANTED)throw new IOException();
            CameraManager m=getSystemService(CameraManager.class);
            for(String id:m.getCameraIdList()){
                CameraCharacteristics c=m.getCameraCharacteristics(id);
                if(c.get(CameraCharacteristics.LENS_FACING)!=CameraCharacteristics.LENS_FACING_BACK)continue;
                var map=c.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
                Size jpg=choose(map.getOutputSizes(ImageFormat.JPEG));
                Size view=choose(map.getOutputSizes(SurfaceHolder.class));
                orientation=c.get(CameraCharacteristics.SENSOR_ORIENTATION);
                preview.getHolder().setFixedSize(view.getWidth(),view.getHeight());
                reader=ImageReader.newInstance(jpg.getWidth(),jpg.getHeight(),ImageFormat.JPEG,2);
                reader.setOnImageAvailableListener(this::normalize,new Handler(getMainLooper()));
                m.openCamera(id,new CameraDevice.StateCallback(){
                    public void onDisconnected(CameraDevice c){c.close();finish();}
                    public void onError(CameraDevice c,int e){c.close();finish();}
                    public void onOpened(CameraDevice d){
                        if(!running){d.close();return;}
                        camera=d;
                        Surface screen=preview.getHolder().getSurface();
                        try{
                            d.createCaptureSession(Arrays.asList(screen,reader.getSurface()),new CameraCaptureSession.StateCallback(){
                                public void onConfigureFailed(CameraCaptureSession s){finish();}
                                public void onConfigured(CameraCaptureSession s){
                                    if(!running){s.close();return;}
                                    capture=s;
                                    try{
                                        var req=d.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW);
                                        req.addTarget(screen);
                                        s.setRepeatingRequest(req.build(),null,null);
                                        ready=true;
                                        show("仅拍测试卡 · 1","拍摄本张");
                                    }catch(Exception e){finish();}
                                }
                            },null);
                        }catch(Exception e){finish();}
                    }
                },null);
                return;
            }
            finish();
        }catch(Exception e){finish();}
    }
    private void snap(){
        try{
            var req=camera.createCaptureRequest(CameraDevice.TEMPLATE_STILL_CAPTURE);
            req.addTarget(reader.getSurface());
            req.set(CaptureRequest.JPEG_ORIENTATION,0);
            capture.capture(req.build(),null,null);
        }catch(Exception e){finish();}
    }
    private void normalize(ImageReader source){
        try(Image im=source.acquireLatestImage()){
            if(!running||im==null)return;
            ByteBuffer buf=im.getPlanes()[0].getBuffer();
            byte[] raw=new byte[buf.remaining()];
            buf.get(raw);
            Bitmap b=BitmapFactory.decodeByteArray(raw,0,raw.length);
            Matrix mat=new Matrix();mat.postRotate(orientation);
            Bitmap upright=Bitmap.createBitmap(b,0,0,b.getWidth(),b.getHeight(),mat,true);
            Bitmap small=Bitmap.createScaledBitmap(upright,480,640,true);
            ByteArrayOutputStream jpg=new ByteArrayOutputStream();
            if(!small.compress(Bitmap.CompressFormat.JPEG,88,jpg)||jpg.size()>524288)throw new IOException();
            byte[] encoded=jpg.toByteArray();
            Bitmap thumb=Bitmap.createScaledBitmap(BitmapFactory.decodeByteArray(encoded,0,encoded.length),180,240,true);
            byte[] result=new byte[230400+encoded.length];
            for(int y=0;y<240;y++)for(int x=0;x<180;x++){
                int p=thumb.getPixel(x,y),i=(320*y+x+70)*3;
                result[i]=(byte)(p>>16);result[i+1]=(byte)(p>>8);result[i+2]=(byte)p;
            }
            System.arraycopy(encoded,0,result,230400,encoded.length);
            if(running)photo.set(result);
            show("已拍 "+(++count)+" · 等待 QEMU 确认",null);
        }catch(Exception e){finish();}
    }
}
