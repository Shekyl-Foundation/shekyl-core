use std::{
    env,
    fs::{remove_file, File},
    io::Write,
    path::Path,
};

#[cfg(feature = "compile-time-generators")]
trait NewGenerators: shekyl_ciphersuite::Ciphersuite {
    fn new_generators() -> shekyl_curve_generators::FcmpGenerators<Self>;
}
#[cfg(feature = "compile-time-generators")]
impl NewGenerators for shekyl_helioselene::Helios {
    fn new_generators() -> shekyl_curve_generators::FcmpGenerators<Self> {
        shekyl_curve_generators::FcmpGenerators::<Self>::new()
    }
}
#[cfg(feature = "compile-time-generators")]
impl NewGenerators for shekyl_helioselene::Selene {
    fn new_generators() -> shekyl_curve_generators::FcmpGenerators<Self> {
        shekyl_curve_generators::FcmpGenerators::<Self>::new()
    }
}

#[cfg(feature = "compile-time-generators")]
fn generator_set<C: NewGenerators>()
where
    C::G: shekyl_ec_divisors::DivisorCurve,
{
    use shekyl_ciphersuite::group::ff::PrimeField;
    use shekyl_ec_divisors::DivisorCurve;

    fn read_point(point: &str, x_str: &str, y_str: &str) -> String {
        format!(
            "
        shekyl_helioselene::{point}::from_xy(
          <
            <shekyl_helioselene::{point} as shekyl_ec_divisors::DivisorCurve>::FieldElement
              as
            shekyl_ciphersuite::group::ff::PrimeField
          >::from_repr({x_str}).expect(\"build script x wasn't reduced\"),
          <
            <shekyl_helioselene::{point} as shekyl_ec_divisors::DivisorCurve>::FieldElement
              as
            shekyl_ciphersuite::group::ff::PrimeField
          >::from_repr({y_str}).expect(\"build script y wasn't reduced\"),
        ).expect(\"generator from build script wasn't on-curve\")
      "
        )
    }

    fn serialize<G: DivisorCurve>(point: &str, generator: G) -> String {
        let (x, y) = G::to_xy(generator).expect("generator was the identity?");
        read_point(
            point,
            &format!("{:?}", x.to_repr().as_ref()),
            &format!("{:?}", y.to_repr().as_ref()),
        )
    }

    let id =
        String::from_utf8(C::ID.to_vec()).expect("Helios/Selene Ciphersuite ID wasn't valid UTF-8");
    let point = format!("{id}Point");
    let path = format!("{}_generators", id.clone().to_lowercase());
    let g_bold_path = path.clone() + "_g_bold";
    let h_bold_path = path.clone() + "_h_bold";
    let path = path + ".rs";

    let generators = C::new_generators();

    let dir = env::var("OUT_DIR").expect("cargo didn't set $OUT_DIR");
    let dir = Path::new(&dir);

    let read_bytes = |path, points: &[C::G]| {
        let mut bytes: Vec<u8> = Vec::with_capacity((2 * 32) * points.len());
        for generator in points {
            let (x, y) = C::G::to_xy(*generator).expect("generator was the identity?");
            bytes.extend(x.to_repr().as_ref());
            bytes.extend(y.to_repr().as_ref());
        }

        {
            let path = dir.join(&path);
            drop(remove_file(&path));
            File::create(&path)
                .expect("failed to create file in $OUT_DIR")
                .write_all(&bytes)
                .expect("couldn't write points as bytes to file in $OUT_DIR");
        }

        format!(
            "
        {{
          const BYTES: &[u8] = include_bytes!(concat!(env!(\"OUT_DIR\"), \"/{path}\"));
          let mut bytes = BYTES;
          let mut x = [0; 32];
          let mut y = [0; 32];
          let mut res = Vec::with_capacity({});
          while !bytes.is_empty() {{
            x.copy_from_slice(&bytes[.. 32]);
            bytes = &bytes[32 ..];
            y.copy_from_slice(&bytes[.. 32]);
            bytes = &bytes[32 ..];
            res.push({});
          }}
          res
        }}
      ",
            points.len(),
            read_point(&point, "x", "y"),
        )
    };

    let path = dir.join(&path);
    drop(remove_file(&path));
    // TODO(shekyl): Consider restricting visibility once downstream consumers are audited.
    // Currently `pub` is required because shekyl-fcmp, shekyl-engine-core and a
    // shekyl-chain-rules bench import these generators.
    File::create(&path)
        .expect("failed to create file in $OUT_DIR")
        .write_all(
            format!(
                "
          /// The FCMP generators for {id}.
          pub static {}_FCMP_GENERATORS:
            std_shims::sync::LazyLock<shekyl_curve_generators::FcmpGenerators<shekyl_helioselene::{}>> =
              std_shims::sync::LazyLock::new(|| shekyl_curve_generators::FcmpGenerators {{
                generators: shekyl_gbp::Generators::new(
                  {},
                  {},
                  {},
                  {},
                ).unwrap()
              }});
        ",
                id.clone().to_uppercase(),
                id,
                serialize(&point, generators.generators.g()),
                serialize(&point, generators.generators.h()),
                read_bytes(g_bold_path, generators.generators.g_bold_slice()),
                read_bytes(h_bold_path, generators.generators.h_bold_slice()),
            )
            .as_bytes(),
        )
        .expect("couldn't write generated source code to file on disk");
}

#[cfg(feature = "compile-time-generators")]
fn generators() {
    generator_set::<shekyl_helioselene::Helios>();
    generator_set::<shekyl_helioselene::Selene>();
    let path =
        Path::new(&env::var("OUT_DIR").expect("cargo didn't set $OUT_DIR")).join("generators.rs");
    drop(remove_file(&path));
    File::create(&path)
        .expect("failed to create file in $OUT_DIR")
        .write_all(
            b"
        include!(concat!(env!(\"OUT_DIR\"), \"/helios_generators.rs\"));
        include!(concat!(env!(\"OUT_DIR\"), \"/selene_generators.rs\"));
      ",
        )
        .expect("couldn't write generated source code to file on disk");
}

#[cfg(not(feature = "compile-time-generators"))]
fn generators() {
    let path =
        Path::new(&env::var("OUT_DIR").expect("cargo didn't set $OUT_DIR")).join("generators.rs");
    drop(remove_file(&path));
    File::create(&path)
        .expect("failed to create file in $OUT_DIR")
        .write_all(
            b"
          /// The FCMP generators for Helios.
          pub static HELIOS_FCMP_GENERATORS: LazyLock<shekyl_curve_generators::FcmpGenerators<Helios>> =
            LazyLock::new(shekyl_curve_generators::FcmpGenerators::<Helios>::new);
          /// The FCMP generators for Selene.
          pub static SELENE_FCMP_GENERATORS: LazyLock<shekyl_curve_generators::FcmpGenerators<Selene>> =
            LazyLock::new(shekyl_curve_generators::FcmpGenerators::<Selene>::new);
      ",
        )
        .expect("couldn't write generated source code to file on disk");
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    generators();
}
