use image::{GrayImage, Luma};
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let img = image::open(&a[1]).unwrap().to_rgb8();
    let out = std::path::Path::new(&a[2]);
    let (w, h) = img.dimensions();
    let bg = [6i32, 18, 46];
    let names = ["sym-fg","sym-blue","fade-bottom","fade-center","text"];
    let mut m: Vec<GrayImage> = names.iter().map(|_| GrayImage::from_pixel(w,h,Luma([255]))).collect();
    let mut acc = [[0u64;4];3]; // bg, white, blue
    for (x, y, p) in img.enumerate_pixels() {
        let (r, g, b) = (p[0] as i32, p[1] as i32, p[2] as i32);
        let d = (((r-bg[0]).pow(2)+(g-bg[1]).pow(2)+(b-bg[2]).pow(2)) as f32).sqrt();
        let fg = d > 110.0; let blue = fg && (b - r) > 45;
        let k = if !fg { if d < 20.0 {Some(0)} else {None} } else if blue && b-r>90 && g<200 {Some(2)} else if r>235 && g>235 {Some(1)} else {None};
        if let Some(k)=k { acc[k][0]+=r as u64; acc[k][1]+=g as u64; acc[k][2]+=b as u64; acc[k][3]+=1; }
        if !fg { continue; }
        let set = |i: usize, m: &mut Vec<GrayImage>| m[i].put_pixel(x,y,Luma([0]));
        if y > 920 { set(4,&mut m); continue; }
        set(0,&mut m);
        if blue { set(1,&mut m); }
        if (520..=740).contains(&x) && y >= 770 { set(2,&mut m); }
        { let (ax,ay,bx,by)=(678.0f32,661.0f32,778.0f32,536.0f32); let (dx,dy)=(bx-ax,by-ay); let l=(dx*dx+dy*dy).sqrt();
          let (ux,uy)=(dx/l,dy/l); let (px,py)=(x as f32-ax,y as f32-ay); let t=(px*ux+py*uy)/l; let sn=px*(-uy)+py*ux;
          if (0.0..=1.0).contains(&t) && sn.abs()<=62.0 { set(3,&mut m); } }
    }
    for k in 0..3 { let n=acc[k][3].max(1); println!("mean{k} #{:02x}{:02x}{:02x}", acc[k][0]/n, acc[k][1]/n, acc[k][2]/n); }
    // mono: fg minus cut lines where blue meets white (hors zones de dégradé)
    let (fgm, bl, fb, fc) = (m[0].clone(), m[1].clone(), m[2].clone(), m[3].clone());
    let mut mono = fgm.clone(); let rad: i32 = 7;
    for y in 0..h as i32 { for x in 0..w as i32 {
        if fgm.get_pixel(x as u32,y as u32)[0] != 0 { continue; }
        let mut nb=false; let mut nw=false; let mut nf=false;
        for dy in -rad..=rad { for dx in -rad..=rad {
            if dx*dx+dy*dy > rad*rad { continue; }
            let (xx,yy)=(x+dx,y+dy); if xx<0||yy<0||xx>=w as i32||yy>=h as i32 { continue; }
            let (xu,yu)=(xx as u32,yy as u32);
            if fb.get_pixel(xu,yu)[0]==0 || fc.get_pixel(xu,yu)[0]==0 { nf=true; }
            if fgm.get_pixel(xu,yu)[0]==0 { if bl.get_pixel(xu,yu)[0]==0 { nb=true } else { nw=true } }
        }}
        if nb && nw && !nf { mono.put_pixel(x as u32,y as u32,Luma([255])); }
    }}
    mono.save(out.join("sym-mono.png")).unwrap();
    for (i,n) in names.iter().enumerate() { m[i].save(out.join(format!("{n}.png"))).unwrap(); }
}
