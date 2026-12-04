package com.example.hacksie;
import android.content.Context;
import android.graphics.*;
import android.view.View;
import java.util.*;
final class FlowView extends View {
    private final String root; private final List<Delegation> edges; private final Paint p=new Paint(3);
    private final Map<String,List<String>> children=new HashMap<>(); private final Map<String,PointF> positions=new LinkedHashMap<>();
    FlowView(Context c,String owner,List<Delegation> e){super(c);root=owner;edges=e;for(Delegation d:e)children.computeIfAbsent(d.sender,k->new ArrayList<>()).add(d.recipient);setContentDescription("Arbore delegări: "+owner+" "+describe());}
    private String describe(){StringBuilder b=new StringBuilder();for(Delegation e:edges)b.append(e.sender).append(" către ").append(e.recipient).append("; ");return b.toString();}
    private int leaves(String u){List<String> a=children.get(u);if(a==null||a.isEmpty())return 1;int n=0;for(String v:a)n+=leaves(v);return n;}
    private int depth(String u){int n=1;for(String v:children.getOrDefault(u,Collections.emptyList()))n=Math.max(n,1+depth(v));return n;}
    @Override protected void onMeasure(int w,int h){setMeasuredDimension(MeasureSpec.getSize(w),Ui.dp(getContext(),depth(root)*76+12));}
    private void place(String u,float left,float right,int level){float x=(left+right)/2,y=Ui.dp(getContext(),36+level*76);positions.put(u,new PointF(x,y));float start=left;int total=leaves(u);for(String v:children.getOrDefault(u,Collections.emptyList())){float end=start+(right-left)*leaves(v)/total;place(v,start,end,level+1);start=end;}}
    @Override protected void onDraw(Canvas c){super.onDraw(c);positions.clear();place(root,0,getWidth(),0);float r=Ui.dp(getContext(),17);boolean dark=(getResources().getConfiguration().uiMode&0x30)==0x20;int ink=dark?0xffe6defa:0xff322451;
        p.setColor(dark?0xffcbb5ff:0xff7553b2);p.setStrokeWidth(Ui.dp(getContext(),2));p.setStyle(Paint.Style.STROKE);
        for(Delegation e:edges){PointF a=positions.get(e.sender),b=positions.get(e.recipient);if(a==null||b==null)continue;float start=a.y+Ui.dp(getContext(),32),end=b.y-r-2,mid=(start+end)/2;Path line=new Path();line.moveTo(a.x,start);line.lineTo(a.x,mid);line.lineTo(b.x,mid);line.lineTo(b.x,end);c.drawPath(line,p);c.drawLine(b.x-6,end-7,b.x,end,p);c.drawLine(b.x+6,end-7,b.x,end,p);}
        p.setStyle(Paint.Style.FILL);p.setTextAlign(Paint.Align.CENTER);for(Map.Entry<String,PointF> entry:positions.entrySet()){String name=entry.getKey().split("@",2)[0];PointF q=entry.getValue();p.setColor(dark?0xff49366f:0xffe9ddff);c.drawCircle(q.x,q.y,r,p);p.setColor(ink);p.setTextSize(Ui.dp(getContext(),16));c.drawText(name.substring(0,1).toUpperCase(Locale.ROOT),q.x,q.y-(p.ascent()+p.descent())/2,p);p.setTextSize(Ui.dp(getContext(),11));if(name.length()>12)name=name.substring(0,11)+"…";c.drawText(name,q.x,q.y+r+Ui.dp(getContext(),12),p);}
    }
}
