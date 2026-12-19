package org.velox.motionlab;

import android.app.Activity;
import android.content.*;
import android.hardware.*;
import android.os.*;
import android.widget.TextView;
import java.io.*;
import java.net.*;
import java.util.concurrent.ArrayBlockingQueue;

public class Collector extends Activity implements SensorEventListener {
    final ArrayBlockingQueue<String> queue=new ArrayBlockingQueue<>(32);
    SensorManager sensors;
    TextView view;
    volatile boolean stopped;
    volatile Socket socket;
    long due, seq, batteryDue;
    String battery;

    public void onCreate(Bundle b){
        super.onCreate(b);
        String key=getIntent().getStringExtra("key");
        if(key==null || !key.matches("[0-9a-f]{64}")){finish();return;}
        getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        view=new TextView(this);
        view.setTextSize(23);
        view.setPadding(72,200,72,100);
        view.setText("Velox OS · M5\n等待本机配对");
        setContentView(view);
        sensors=getSystemService(SensorManager.class);
        new Thread(()->connect(key)).start();
    }
    public void onResume(){
        super.onResume();
        if(sensors==null || stopped || !sensors.registerListener(this,
            sensors.getDefaultSensor(Sensor.TYPE_ACCELEROMETER),10000,0))finish();
    }
    public void onPause(){
        stopped=true;
        if(sensors!=null)sensors.unregisterListener(this);
        queue.offer("");
        new Thread(()->{try{if(socket!=null)socket.close();}catch(IOException ignored){}}).start();
        super.onPause();
        finish();
    }
    void connect(String key){
        try(Socket s=new Socket()){
            socket=s;
            s.connect(new InetSocketAddress("127.0.0.1",26425),2500);
            s.setTcpNoDelay(true);
            DataOutputStream out=new DataOutputStream(s.getOutputStream());
            out.writeBytes(key+"\n");
            BufferedReader feedback=new BufferedReader(new InputStreamReader(s.getInputStream(),"UTF-8"));
            new Thread(()->{
                try{
                    while(!stopped){
                        String msg=feedback.readLine();
                        if(msg==null)break;
                        runOnUiThread(()->view.setText("Velox OS · M5\n电池与加速度 · 前台采集\n\n"+msg.replace('|','\n')));
                    }
                }catch(IOException ignored){}
                runOnUiThread(this::finish);
            }).start();
            while(!stopped){
                String row=queue.take();
                if(row.isEmpty())break;
                out.writeBytes(row+"\n");
            }
        }catch(Exception e){runOnUiThread(this::finish);}
    }
    public void onAccuracyChanged(Sensor s,int a){}
    public void onSensorChanged(SensorEvent e){
        if(stopped || e.timestamp<due)return;
        if(due==0 || e.timestamp-due>40000000L)due=e.timestamp;
        due+=40000000L;
        if(e.timestamp>=batteryDue){
            Intent b=registerReceiver(null,new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
            if(b==null){finish();return;}
            int level=Math.round(100f*b.getIntExtra(BatteryManager.EXTRA_LEVEL,-1)/b.getIntExtra(BatteryManager.EXTRA_SCALE,100));
            int power=b.getIntExtra(BatteryManager.EXTRA_PLUGGED,0)>0?1:0;
            int status=b.getIntExtra(BatteryManager.EXTRA_STATUS,1);
            int ref=getSystemService(BatteryManager.class).getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY);
            battery=level+" "+power+" "+status+" "+ref;
            batteryDue=e.timestamp+1000000000L;
        }
        if(!queue.offer((++seq)+" "+e.timestamp+" "+e.values[0]+" "+e.values[1]+" "+e.values[2]+" "+battery))finish();
    }
}
